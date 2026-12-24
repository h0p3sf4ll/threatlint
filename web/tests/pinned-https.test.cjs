'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const https = require('node:https');
const { Readable } = require('node:stream');
const { pinnedFetch, privateHostsAllowed } = require('../lib/pinned-https.cjs');
const { modelServerFetch, runOpenAi } = require('../lib/providers.cjs');
const { listConfiguredModels } = require('../lib/model-discovery.cjs');

// No socket opens here: https.request is replaced per test and every DNS answer is injected.
const URL_TEXT = 'https://git.example.com/api/v3/user';

/** Replace https.request with an answer of { status, headers, body }; records each request and its pinned lookup. */
function fakeHttps(
  t,
  { status = 200, headers = { 'content-type': 'application/json' }, body = '{}' } = {},
) {
  const requests = [];
  t.mock.method(https, 'request', (url, options, callback) => {
    const request = new EventEmitter();
    request.end = sent => {
      const pinned = new Promise(resolve =>
        // Node hands lookup the bare name: an IPv6 literal without its URL brackets.
        options.lookup(url.hostname.replace(/^\[|\]$/g, ''), { all: true }, (error, addresses) =>
          resolve(addresses),
        ),
      );
      const foreign = new Promise(resolve =>
        options.lookup('other.example.com', {}, error => resolve(error?.code)),
      );
      requests.push({ url: String(url), options, sent, pinned, foreign });
      const response = Readable.from(body ? [Buffer.from(body)] : []);
      Object.assign(response, { statusCode: status, headers });
      process.nextTick(() => callback(response));
    };
    return request;
  });
  return requests;
}

describe('Feature: Custom hosts are reached only through the DNS pin', () => {
  const V6 = 'https://[2606:4700:4700::1111]/api/v3/user';
  // [where, policy, the address it resolves to, outcome, the URL (default URL_TEXT; an IPv6 literal resolves bare)]
  for (const [where, policy, address, outcome, urlText = URL_TEXT] of [
    ['desktop', {}, '140.82.112.4', 'allowed'],
    ['desktop', {}, '10.0.0.5', 'allowed'],
    ['the hosted gateway', { hosted: true }, '140.82.112.4', 'allowed'],
    ['the hosted gateway', { hosted: true }, '10.0.0.5', 'SCM_PRIVATE_HOST'],
    [
      'the hosted gateway with the operator opt-in',
      { hosted: true, env: { THREATLINT_SCM_ALLOW_PRIVATE_HOSTS: '1' } },
      '10.0.0.5',
      'allowed',
    ],
    [
      'a profile worker',
      { env: { THREATLINT_PROFILE_WORKER: '1' } },
      '192.168.1.2',
      'SCM_PRIVATE_HOST',
    ],
    ['desktop', {}, '127.0.0.1', 'SCM_PROVIDER_FAILED'],
    ['desktop', {}, '169.254.169.254', 'SCM_PROVIDER_FAILED'],
    ['desktop', {}, '::1', 'SCM_PROVIDER_FAILED'],
    ['desktop', {}, '::ffff:127.0.0.1', 'SCM_PROVIDER_FAILED'],
    ['desktop', {}, '0.0.0.0', 'SCM_PROVIDER_FAILED'],
    ['desktop', {}, '2606:4700:4700::1111', 'allowed', V6],
    ['desktop', {}, '::1', 'SCM_PROVIDER_FAILED', 'https://[::1]/api/v3/user'],
  ])
    it(`Scenario: Given ${where} and a host resolving to ${address}, when fetched, then ${outcome === 'allowed' ? 'the request connects to that address only' : `${outcome} before any request`}`, async t => {
      const requests = fakeHttps(t);
      const lookups = [];
      const lookup = async (host, options) => {
        lookups.push({ host, options, requested: requests.length });
        return [{ address, family: address.includes(':') ? 6 : 4 }];
      };
      const fetching = pinnedFetch(
        urlText,
        { headers: { Authorization: 'Bearer synthetic' } },
        { lookup, allowPrivate: privateHostsAllowed({ env: {}, ...policy }) },
      );
      if (outcome === 'allowed') {
        const response = await fetching;
        assert.equal(response.ok, true);
        assert.equal(requests.length, 1);
        assert.deepEqual(await requests[0].pinned, [
          { address, family: address.includes(':') ? 6 : 4 },
        ]);
        assert.equal(await requests[0].foreign, 'SCM_PROVIDER_FAILED');
        assert.equal(requests[0].options.agent, false);
        assert.equal(requests[0].options.headers.Authorization, 'Bearer synthetic');
      } else {
        await assert.rejects(fetching, { code: outcome });
        assert.equal(requests.length, 0);
      }
      assert.deepEqual(lookups, [
        {
          host: new URL(urlText).hostname.replace(/^\[|\]$/g, ''),
          options: { all: true, verbatim: true },
          requested: 0,
        },
      ]);
    });

  it('Scenario: Given a fixed cloud host on a private address, when fetched as not custom, then the generic SCM_PROVIDER_FAILED', async t => {
    fakeHttps(t);
    await assert.rejects(
      pinnedFetch(
        URL_TEXT,
        {},
        {
          lookup: async () => [{ address: '10.0.0.5', family: 4 }],
          customHost: false,
        },
      ),
      { code: 'SCM_PROVIDER_FAILED' },
    );
  });

  for (const status of [301, 302, 307, 308])
    it(`Scenario: Given a ${status} answer, when fetched, then it is returned as not ok and its Location is never visited`, async t => {
      const requests = fakeHttps(t, {
        status,
        headers: { location: 'https://evil.example/elsewhere' },
        body: '',
      });
      const response = await pinnedFetch(
        URL_TEXT,
        {},
        {
          lookup: async () => [{ address: '140.82.112.4', family: 4 }],
        },
      );
      assert.equal(response.ok, false);
      assert.equal(response.status, status);
      assert.equal(requests.length, 1);
    });

  const form = () => {
    const value = new FormData();
    value.append('title', 'report.pdf');
    value.append('file', new Blob(['%PDF-synthetic'], { type: 'application/pdf' }), 'report.pdf');
    return value;
  };
  // [body kind, the body, the Content-Type sent (null: none), text the sent bytes contain]
  for (const [kind, body, type, contains] of [
    ['a string', () => 'form=1', null, 'form=1'],
    ['a FormData', form, /^multipart\/form-data; boundary=/, 'name="file"; filename="report.pdf"'],
  ])
    it(`Scenario: Given a POST with ${kind} body and a Headers object, when fetched, then the method, headers and encoded body are sent and the answer reads as a WHATWG Response`, async t => {
      const requests = fakeHttps(t, {
        status: 201,
        headers: { 'content-type': 'application/json', 'x-multi': ['a', 'b'] },
        body: '{"token":"synthetic"}',
      });
      const response = await pinnedFetch(
        URL_TEXT,
        { method: 'POST', headers: new Headers({ 'X-One': '1' }), body: body() },
        { lookup: async () => [{ address: '140.82.112.4', family: 4 }] },
      );
      assert.equal(requests[0].options.method, 'POST');
      assert.equal(requests[0].options.headers['x-one'], '1');
      if (type) assert.match(requests[0].options.headers['content-type'], type);
      else assert.equal(requests[0].options.headers['content-type'], undefined);
      assert.ok(String(requests[0].sent).includes(contains));
      assert.equal(response.status, 201);
      assert.equal(response.headers.get('x-multi'), 'a, b');
      assert.deepEqual(await response.json(), { token: 'synthetic' });
    });

  it('Scenario: Given a 204 answer, when fetched, then the Response has no body', async t => {
    fakeHttps(t, { status: 204, body: '' });
    const response = await pinnedFetch(
      URL_TEXT,
      {},
      {
        lookup: async () => [{ address: '140.82.112.4', family: 4 }],
      },
    );
    assert.equal(response.body, null);
  });

  for (const url of ['http://git.example.com/api', 'https://user:pass@git.example.com/api'])
    it(`Scenario: Given ${url}, when fetched, then it is refused before any lookup`, async t => {
      fakeHttps(t);
      await assert.rejects(pinnedFetch(url, {}, { lookup: async () => assert.fail('looked up') }), {
        code: 'SCM_PROVIDER_FAILED',
      });
    });
});

describe('Feature: a hosted worker reaches the model server a user typed only through the DNS pin', () => {
  const WORKER = { THREATLINT_PROFILE_WORKER: '1' };
  const OPTED_IN = { ...WORKER, THREATLINT_SCM_ALLOW_PRIVATE_HOSTS: '1' };
  const MODELS = 'https://models.example.com/v1/models';
  for (const [where, env, url, address, outcome] of [
    ['desktop', {}, MODELS, '10.0.0.5', 'fetch'],
    ['a worker', WORKER, 'http://localhost:1234/v1/models', '127.0.0.1', 'fetch'],
    ['a worker with the operator opt-in', OPTED_IN, MODELS, '10.0.0.5', 'pinned'],
    [
      'a worker with the operator opt-in',
      OPTED_IN,
      'https://localhost:1234/v1/models',
      '127.0.0.1',
      'fetch',
    ],
    ['a worker', WORKER, MODELS, '140.82.112.4', 'pinned'],
    ['a worker', WORKER, MODELS, '10.0.0.5', /private network address/],
    ['a worker', WORKER, MODELS, '169.254.169.254', /cannot be reached at this address/],
    // The opt-in is for private networks only: a reserved address stays refused, as a name or as a literal.
    ...[
      [MODELS, '127.0.0.1'],
      ['https://169.254.169.254/v1/models', '169.254.169.254'],
      ['https://[fe80::1]/v1/models', 'fe80::1'],
    ].map(([url, address]) => [
      'a worker with the operator opt-in',
      OPTED_IN,
      url,
      address,
      /cannot be reached at this address/,
    ]),
  ])
    it(`Scenario: Given ${where} and ${new URL(url).host} at ${address}, when it is asked, then ${outcome instanceof RegExp ? 'it is refused before any request' : `the request goes through ${outcome}`}`, async t => {
      const requests = fakeHttps(t);
      let direct = 0;
      const asked = modelServerFetch(
        url,
        { headers: {} },
        {
          env,
          fetchImpl: async () => (direct++, new Response('{}')),
          lookup: async () => [{ address, family: address.includes(':') ? 6 : 4 }],
        },
      );
      if (outcome instanceof RegExp) await assert.rejects(asked, outcome);
      else assert.equal((await asked).status, 200);
      assert.equal(direct, outcome === 'fetch' ? 1 : 0);
      assert.equal(requests.length, outcome === 'pinned' ? 1 : 0);
    });

  it('Scenario: Given a worker and a model server on a private address, when its models are listed or a review runs, then neither sends a request', async t => {
    const requests = fakeHttps(t);
    t.mock.method(globalThis, 'fetch', async () => assert.fail('fetched directly'));
    const before = process.env.THREATLINT_PROFILE_WORKER;
    process.env.THREATLINT_PROFILE_WORKER = '1';
    t.after(() => {
      if (before === undefined) delete process.env.THREATLINT_PROFILE_WORKER;
      else process.env.THREATLINT_PROFILE_WORKER = before;
    });
    const baseUrl = 'https://10.0.0.5/v1';
    await assert.rejects(
      listConfiguredModels({ provider: 'lmstudio', baseUrl }),
      /private network address/,
    );
    await assert.rejects(
      runOpenAi({
        provider: 'lmstudio',
        baseUrl,
        model: 'm',
        systemPrompt: 's',
        userMessage: 'u',
        onEvent() {},
      }),
      /private network address/,
    );
    assert.equal(requests.length, 0);
  });
});
