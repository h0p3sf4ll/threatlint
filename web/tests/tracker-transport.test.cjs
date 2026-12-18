'use strict';

/*
 * The one outbound path of the Issue-management trackers (web/lib/trackers/transport.cjs). Every
 * transport is a recording fake fetch; nothing reaches a network.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const transport = require('../lib/trackers/transport.cjs');

const GENERIC =
  'Issue provider request failed or timed out. Check connection settings and provider availability.';
const ONLY_EXAMPLE = url => url.protocol === 'https:' && url.hostname === 'tracker.example.test';

function recorder(answer = () => Response.json({ ok: true })) {
  const calls = [];
  return {
    calls,
    fetchImpl: async (url, options) => {
      calls.push({ url, options });
      return answer(url, options);
    },
  };
}
const prepared =
  (url, allows = ONLY_EXAMPLE) =>
  () => ({ url, headers: { Authorization: 'Bearer fixture-token' }, allows });

describe('Feature: Tracker transport', () => {
  it('Scenario: Given a prepared URL outside the host policy, when request runs, then it fails with the generic 502 and fetch is never called', async () => {
    for (const url of [
      'https://evil.example/rest',
      'http://tracker.example.test/rest',
      'not a url',
    ]) {
      const { fetchImpl, calls } = recorder();
      await assert.rejects(transport.request(prepared(url), {}, fetchImpl), {
        status: 502,
        message: GENERIC,
      });
      assert.equal(calls.length, 0, url);
    }
  });

  it('Scenario: Given a prepare step that throws or has no host policy, when request runs, then it fails with the generic 502 and fetch is never called', async () => {
    const { fetchImpl, calls } = recorder();
    await assert.rejects(
      transport.request(
        () => {
          throw new TypeError('cannot build');
        },
        {},
        fetchImpl,
      ),
      { status: 502, message: GENERIC },
    );
    await assert.rejects(
      transport.request(prepared('https://tracker.example.test/x', null), {}, fetchImpl),
      { status: 502, message: GENERIC },
    );
    assert.equal(calls.length, 0);
  });

  it('Scenario: Given an allowed GET, when request runs, then it sends the prepared headers without Content-Type, refuses redirects and carries a signal', async () => {
    const { fetchImpl, calls } = recorder();
    assert.deepEqual(
      await transport.request(prepared('https://tracker.example.test/x'), {}, fetchImpl),
      { ok: true },
    );
    assert.equal(calls.length, 1);
    assert.equal(calls[0].options.method, 'GET');
    assert.deepEqual(calls[0].options.headers, { Authorization: 'Bearer fixture-token' });
    assert.equal(calls[0].options.redirect, 'error');
    assert.ok(calls[0].options.signal instanceof AbortSignal);
    assert.equal(calls[0].options.body, undefined);
  });

  it('Scenario: Given a body and a content type, when request runs, then the body is JSON and the Content-Type follows the prepared headers', async () => {
    const { fetchImpl, calls } = recorder();
    await transport.request(
      prepared('https://tracker.example.test/x'),
      { method: 'PATCH', body: [{ op: 'add' }], contentType: 'application/json-patch+json' },
      fetchImpl,
    );
    assert.equal(
      JSON.stringify(calls[0].options.headers),
      JSON.stringify({
        Authorization: 'Bearer fixture-token',
        'Content-Type': 'application/json-patch+json',
      }),
    );
    assert.equal(calls[0].options.body, '[{"op":"add"}]');
  });

  it('Scenario: Given an upstream 401 or 500, when request runs, then the error hides the body, keeps the upstream status and maps 401 to 403', async () => {
    for (const [status, mapped] of [
      [401, 403],
      [500, 502],
    ]) {
      const { fetchImpl } = recorder(() => new Response('private upstream body', { status }));
      await assert.rejects(
        transport.request(prepared('https://tracker.example.test/x'), {}, fetchImpl),
        error =>
          error.status === mapped &&
          error.upstreamStatus === status &&
          error.message ===
            `Issue provider returned HTTP ${status}. Check permissions and workflow settings.`,
      );
    }
  });

  it('Scenario: Given a response over the size cap, when request runs, then it is refused as too large', async () => {
    const { fetchImpl } = recorder(
      () =>
        new Response('{}', {
          headers: { 'content-length': String(transport.MAX_RESPONSE + 1) },
        }),
    );
    await assert.rejects(
      transport.request(prepared('https://tracker.example.test/x'), {}, fetchImpl),
      { status: 502, message: 'Provider response is too large' },
    );
  });

  it('Scenario: Given includeHeaders, when request runs, then the data and the response headers are returned', async () => {
    const { fetchImpl } = recorder(() =>
      Response.json([1], { headers: { link: '<https://x>; rel="next"' } }),
    );
    const result = await transport.request(
      prepared('https://tracker.example.test/x'),
      { includeHeaders: true },
      fetchImpl,
    );
    assert.deepEqual(result.data, [1]);
    assert.equal(result.headers.get('link'), '<https://x>; rel="next"');
  });
});

describe('Feature: A server a user typed is looked up and pinned before anything is sent', () => {
  const PRIVATE =
    'This server is on a private network. Private servers can be connected from the desktop app, or when your administrator allows them.';
  for (const [address, allowPrivate, outcome] of [
    ['140.82.112.4', false, 'sent'],
    ['10.0.0.5', true, 'sent'],
    ['10.0.0.5', false, 'private'],
    ['127.0.0.1', true, 'refused'],
    ['169.254.169.254', true, 'refused'],
    ['0.0.0.0', true, 'refused'],
  ])
    it(`Scenario: Given a custom host resolving to ${address} with private networks ${allowPrivate ? 'allowed' : 'refused'}, when request runs, then it is ${outcome}`, async () => {
      const { fetchImpl, calls } = recorder();
      const lookups = [];
      const lookup = async host => {
        lookups.push({ host, sent: calls.length });
        return [{ address, family: 4 }];
      };
      const sending = transport.request(prepared('https://tracker.example.test/x'), {}, fetchImpl, {
        custom: true,
        lookup,
        allowPrivate,
      });
      if (outcome === 'sent') {
        assert.deepEqual(await sending, { ok: true });
        assert.equal(calls.length, 1);
      } else {
        await assert.rejects(
          sending,
          outcome === 'private'
            ? { status: 400, message: PRIVATE }
            : { status: 502, message: GENERIC },
        );
        assert.equal(calls.length, 0);
      }
      assert.deepEqual(lookups, [{ host: 'tracker.example.test', sent: 0 }]);
    });

  it('Scenario: Given a fixed provider host, when request runs, then nothing is looked up', async () => {
    const { fetchImpl, calls } = recorder();
    const lookup = async () => assert.fail('looked up a fixed provider host');
    await transport.request(prepared('https://tracker.example.test/x'), {}, fetchImpl, { lookup });
    assert.equal(calls.length, 1);
  });

  it('Scenario: Given an adapter whose credential sign-in fails, when its context requests twice, then the fixed sign-in error reaches the caller unchanged, it is asked once and nothing is sent', async () => {
    const { HttpError } = require('../lib/http.cjs');
    const { fetchImpl, calls } = recorder();
    let asked = 0;
    const adapter = {
      url: (_connection, suffix) => `https://tracker.example.test${suffix}`,
      authorization: async () => {
        asked++;
        throw new HttpError('Microsoft Entra ID refused the sign-in', 400);
      },
      extraHeaders: {},
      hosts: { allows: ONLY_EXAMPLE },
    };
    const ctx = transport.contextFor(adapter, {}, { fetchImpl });
    for (let attempt = 0; attempt < 2; attempt++)
      await assert.rejects(ctx.request('/x'), {
        status: 400,
        message: 'Microsoft Entra ID refused the sign-in',
      });
    assert.equal(asked, 1);
    assert.equal(calls.length, 0);
  });
});
