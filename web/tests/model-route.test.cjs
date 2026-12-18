'use strict';

/**
 * Feature: the model route resolver (lib/model-route.cjs) fails closed for a broken descriptor.
 *
 * The resolver is pure, so these scenarios hand it synthetic descriptors and fake seams, including the mistakes a
 * newcomer could make when copying another provider's descriptor, and prove each one is refused rather than routed
 * to a default host or given another provider's key.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { resolveModelRoute } = require('../lib/model-route.cjs');

const NO_ADDRESS = error =>
  error.message === 'The model provider resolved no API address; the run was not sent' &&
  error.status === 500;

const descriptor = fields =>
  Object.freeze({
    id: 'newcomer',
    protocol: 'messages',
    sessionKeyField: 'newcomerKey',
    origin: 'credential',
    efforts: Object.freeze(['low']),
    missingKey: 'Add a newcomer key',
    headers: null,
    ...fields,
  });

/** Fake seams; configuredKey answers from `credentials` and records what it was asked. */
function seams({ credential = { key: '' }, ...rest } = {}) {
  const asked = [];
  return {
    asked,
    seams: {
      purpose: 'review',
      modelRule: null,
      configuredKey: (provider, sessionKey, options) => {
        asked.push({ provider, sessionKey, options });
        return typeof credential === 'function' ? credential(sessionKey) : credential;
      },
      validateBaseUrl: value => value,
      defaultModel: () => 'policy-model',
      normalizeEffort: (_provider, value) => (value ? null : ''),
      ...rest,
    },
  };
}
const message = { model: 'm', newcomerKey: 'session-key', apiKey: 'other-key' };

describe('Feature: an HTTP route that resolves no host is refused', () => {
  it('Scenario: Given a copied credential origin whose resolver names no base URL when a session or environment key resolves then it is refused instead of reaching a default host', () => {
    for (const credential of [
      { key: 'session-key', source: 'session' },
      { key: 'env-key', source: 'NEWCOMER_API_KEY' },
      { key: 'k', source: 'session', baseUrl: '' },
      { key: 'k', source: 'session', baseUrl: null },
    ]) {
      const { seams: fake } = seams({ credential });
      assert.throws(() => resolveModelRoute(descriptor({}), message, fake), NO_ADDRESS);
    }
  });

  it('Scenario: Given a keyless HTTP route with a credential origin when resolved then it is refused', () => {
    const { seams: fake } = seams();
    const route = descriptor({ sessionKeyField: null, missingKey: null });
    assert.throws(() => resolveModelRoute(route, message, fake), NO_ADDRESS);
  });

  it('Scenario: Given an HTTP protocol with a null, plain-http or misspelled origin when resolved then it is refused', () => {
    for (const protocol of ['messages', 'chat-completions', 'responses'])
      for (const origin of [null, 'http://api.example', 'credentials', '', 'LMSTUDIO']) {
        const { seams: fake } = seams({ credential: { key: 'k', baseUrl: 'https://x.example' } });
        assert.throws(
          () => resolveModelRoute(descriptor({ protocol, origin }), message, fake),
          NO_ADDRESS,
          `${protocol} ${origin}`,
        );
      }
  });

  it('Scenario: Given a fixed https origin, a credential host or the LM Studio URL when resolved then that is the base URL', () => {
    const { seams: fake } = seams({ credential: { key: 'k', baseUrl: 'https://gateway.example' } });
    assert.equal(
      resolveModelRoute(descriptor({ origin: 'https://api.example/v1' }), message, fake).baseUrl,
      'https://api.example/v1',
    );
    assert.equal(
      resolveModelRoute(descriptor({}), message, fake).baseUrl,
      'https://gateway.example',
    );
    const lmstudio = descriptor({ origin: 'lmstudio', sessionKeyField: null, missingKey: null });
    const url = 'http://127.0.0.1:1234/v1';
    assert.equal(resolveModelRoute(lmstudio, { ...message, lmstudioUrl: url }, fake).baseUrl, url);
  });
});

describe('Feature: a route reads only its own credential', () => {
  it('Scenario: Given a keyed route when resolved then the credential lookup gets its own provider id, its own field, the region, the Foundry resource and the model only', () => {
    const { seams: fake, asked } = seams({
      credential: { key: 'k', baseUrl: 'https://x.example' },
    });
    resolveModelRoute(
      descriptor({}),
      {
        ...message,
        bedrockRegion: 'us-east-2',
        foundryResource: 'my-foundry',
        baseUrl: 'https://attacker.example',
        lmstudioUrl: 'https://attacker.example',
      },
      fake,
    );
    assert.deepEqual(asked, [
      {
        provider: 'newcomer',
        sessionKey: 'session-key',
        options: { region: 'us-east-2', resource: 'my-foundry', model: message.model },
      },
    ]);
  });

  it('Scenario: Given a credential that names a missing address when resolved then that message is shown with status 400, not the generic 500', () => {
    const { seams: fake } = seams({
      credential: { key: 'k', baseUrl: null, missingAddress: 'Enter your resource name' },
    });
    assert.throws(
      () => resolveModelRoute(descriptor({}), message, fake),
      error => error.message === 'Enter your resource name' && error.status === 400,
    );
  });

  it('Scenario: Given a keyless route when resolved then no credential is looked up and the key is null', () => {
    for (const protocol of ['claude-code', 'codex']) {
      const { seams: fake, asked } = seams({ credential: () => assert.fail('looked up') });
      const route = descriptor({ protocol, origin: null, sessionKeyField: null, missingKey: null });
      const settings = resolveModelRoute(route, message, fake);
      assert.deepEqual([settings.key, settings.baseUrl, asked.length], [null, null, 0], protocol);
    }
  });

  it('Scenario: Given a keyed route with no credential when resolved then its own missing-key message is shown', () => {
    const { seams: fake } = seams({ credential: { key: '', source: null } });
    assert.throws(
      () => resolveModelRoute(descriptor({}), message, fake),
      error => error.message === 'Add a newcomer key' && error.status === 400,
    );
  });
});

describe('Feature: model, effort and headers', () => {
  it('Scenario: Given no model rule when resolved then the shared check applies and the model is trimmed', () => {
    const { seams: fake } = seams({ credential: { key: 'k', baseUrl: 'https://x.example' } });
    assert.equal(resolveModelRoute(descriptor({}), { ...message, model: ' m ' }, fake).model, 'm');
    assert.throws(
      () => resolveModelRoute(descriptor({}), { ...message, model: '' }, fake),
      /Choose a model in Settings before running/,
    );
  });

  it('Scenario: Given a model rule when resolved then it receives the message, purpose and policy seam', () => {
    const seen = [];
    const { seams: fake } = seams({
      credential: { key: 'k', baseUrl: 'https://x.example' },
      purpose: 'chat',
      modelRule: (input, context) => {
        seen.push([input, context.purpose, context.defaultModel()]);
        return ' chosen ';
      },
    });
    assert.equal(resolveModelRoute(descriptor({}), message, fake).model, 'chosen');
    assert.deepEqual(seen, [[message, 'chat', 'policy-model']]);
  });

  it('Scenario: Given a refused effort when resolved then the effort message is shown', () => {
    const { seams: fake } = seams({ credential: { key: 'k', baseUrl: 'https://x.example' } });
    assert.throws(
      () => resolveModelRoute(descriptor({}), { ...message, effort: 'max' }, fake),
      /Choose a supported effort level for this provider in Settings/,
    );
  });

  it('Scenario: Given a route with or without headers when resolved then the settings carry them or an undefined headers key', () => {
    const headers = Object.freeze({ 'X-Editor': 'Threatlint' });
    const { seams: fake } = seams({ credential: { key: 'k', baseUrl: 'https://x.example' } });
    assert.equal(resolveModelRoute(descriptor({ headers }), message, fake).headers, headers);
    const settings = resolveModelRoute(descriptor({}), message, fake);
    assert.ok(Object.hasOwn(settings, 'headers'));
    assert.equal(settings.headers, undefined);
  });
});
