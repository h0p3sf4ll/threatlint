'use strict';

/**
 * Feature: Grok, Bedrock's other models and Microsoft Foundry.
 *
 * grok            xAI's OpenAI-compatible API at api.grok.com, keyed by XAI_API_KEY
 * bedrock-models  every non-Claude Bedrock model, through Bedrock Mantle with the Bedrock API key
 * foundry         any Microsoft Foundry deployment, through the resource's OpenAI-compatible v1 API
 * foundry-claude  Claude deployments, through the resource's Anthropic Messages endpoint
 * Every request here goes to a stubbed fetch; nothing leaves the process.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { providerRequest, runModel } = require('../lib/pipeline.cjs');
const catalog = require('../lib/model-catalog.cjs');
const { listConfiguredModels } = require('../lib/model-discovery.cjs');
const { createModelPreferences } = require('../lib/model-preferences.cjs');

const CLEARED = [
  'XAI_API_KEY',
  'AWS_BEARER_TOKEN_BEDROCK',
  'BEDROCK_API_KEY',
  'AWS_REGION',
  'AWS_DEFAULT_REGION',
  'AZURE_FOUNDRY_API_KEY',
  'ANTHROPIC_FOUNDRY_API_KEY',
  'AZURE_FOUNDRY_RESOURCE',
  'ANTHROPIC_FOUNDRY_RESOURCE',
];
const saved = {};
let home;
before(() => {
  for (const name of [...CLEARED, 'HOME', 'USERPROFILE']) saved[name] = process.env[name];
  for (const name of CLEARED) delete process.env[name];
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-cloud-providers-'));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
});
after(() => {
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(home, { recursive: true, force: true, maxRetries: 10 });
});

/** A fetch stand-in that records each request and answers with the given JSON. */
function recordingFetch(body = { data: [] }, status = 200) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url: String(url), headers: new Headers(init.headers), init });
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    });
  };
  return { calls, fetchImpl };
}

describe('Feature: Grok', () => {
  it('Scenario: Given a session key when a Grok run is resolved then it goes to api.grok.com with that key', () => {
    const settings = providerRequest({ provider: 'grok', xaiApiKey: 'xai-k', model: 'grok-4.7' });
    assert.deepEqual(
      [settings.baseUrl, settings.key, settings.model],
      ['https://api.grok.com/v1', 'xai-k', 'grok-4.7'],
    );
  });

  it('Scenario: Given XAI_API_KEY and no session key when the key is resolved then the environment key is used and named', () => {
    assert.deepEqual(catalog.configuredKey('grok', '', { env: { XAI_API_KEY: 'env-xai' }, home }), {
      key: 'env-xai',
      source: 'XAI_API_KEY',
    });
  });

  it('Scenario: Given the xAI model list when Load models runs then only chat models remain, newest first, and the key goes only as a bearer token to api.grok.com', async () => {
    const { calls, fetchImpl } = recordingFetch({
      data: [
        { id: 'grok-4.5' },
        { id: 'grok-imagine-image' },
        { id: 'grok-4.7' },
        { id: 'grok-4.20-multi-agent-0309' },
        { id: 'grok-imagine-video' },
        { id: 'other-model' },
        { id: 42 },
      ],
    });
    const models = await catalog.listModels('grok', { key: 'xai-k' }, { fetchImpl });
    assert.deepEqual(
      models.map(model => model.id),
      ['grok-4.7', 'grok-4.5'],
    );
    assert.equal(calls[0].url, 'https://api.grok.com/v1/models');
    assert.equal(calls[0].headers.get('authorization'), 'Bearer xai-k');
    assert.equal(calls[0].init.redirect, 'error');
  });

  it('Scenario: Given no Grok key when Load models runs then it explains where the key comes from', async () => {
    await assert.rejects(
      listConfiguredModels({ provider: 'grok' }, { fetchImpl: () => assert.fail('no request') }),
      error => error.status === 401 && /XAI_API_KEY/.test(error.message),
    );
  });
});

describe('Feature: Bedrock serves models other than Claude', () => {
  it('Scenario: Given a model family when a Bedrock (other models) run is resolved then Mantle is called on the path that family is served under', () => {
    const resolved = (model, bedrockRegion) =>
      providerRequest({ provider: 'bedrock-models', bedrockApiKey: 'b', model, bedrockRegion })
        .baseUrl;
    assert.equal(resolved('deepseek.v3.2'), 'https://bedrock-mantle.us-east-1.api.aws/v1');
    assert.equal(
      resolved('qwen.qwen3-32b', 'eu-west-1'),
      'https://bedrock-mantle.eu-west-1.api.aws/v1',
    );
    for (const model of [
      'openai.gpt-oss-120b',
      'us.openai.gpt-oss-20b',
      'xai.grok-4.6',
      'google.gemma-3-27b-it',
    ])
      assert.equal(
        resolved(model, 'us-west-2'),
        'https://bedrock-mantle.us-west-2.api.aws/openai/v1',
        model,
      );
  });

  it('Scenario: Given a China region when Bedrock (other models) is resolved then it is refused with a message, while Claude on Bedrock still lists its source', async () => {
    assert.throws(
      () =>
        providerRequest({
          provider: 'bedrock-models',
          bedrockApiKey: 'b',
          model: 'deepseek.v3.2',
          bedrockRegion: 'cn-north-1',
        }),
      error => error.status === 400 && /not offered in the China regions/.test(error.message),
    );
    const sources = await catalog.credentialSources({
      env: { AWS_REGION: 'cn-north-1', AWS_BEARER_TOKEN_BEDROCK: 'b' },
      home,
      run: async () => ({ stdout: '' }),
      claudeCodeStatus: async () => ({ source: null }),
      codexStatus: async () => ({ installed: false, loggedIn: false, source: null }),
    });
    assert.equal(sources.bedrock, 'AWS_BEARER_TOKEN_BEDROCK');
    assert.equal(sources['bedrock-models'], 'AWS_BEARER_TOKEN_BEDROCK');
  });

  it('Scenario: Given the Mantle model list when Load models runs then Claude, Daybreak Blue and non-chat models are left out, and the key goes only to the regional Mantle host', async () => {
    const { calls, fetchImpl } = recordingFetch({
      data: [
        { id: 'qwen.qwen3-32b' },
        { id: 'anthropic.claude-haiku-5-5' },
        { id: 'us.anthropic.claude-opus-5-5' },
        { id: 'openai.gpt-daybreak-blue-5.6-sol' },
        { id: 'deepseek.v3.2' },
        { id: 'amazon.titan-embed-text-v2' },
        { id: 'openai.gpt-oss-120b' },
      ],
    });
    const result = await listConfiguredModels(
      { provider: 'bedrock-models', key: 'bedrock-session', bedrockRegion: 'us-west-2' },
      { fetchImpl },
    );
    assert.deepEqual(
      result.models.map(model => model.id),
      ['deepseek.v3.2', 'openai.gpt-oss-120b', 'qwen.qwen3-32b'],
    );
    assert.deepEqual(
      [result.source, result.region, result.manual],
      ['session', 'us-west-2', false],
    );
    assert.equal(calls[0].url, 'https://bedrock-mantle.us-west-2.api.aws/v1/models');
    assert.equal(calls[0].headers.get('authorization'), 'Bearer bedrock-session');
    assert.doesNotMatch(JSON.stringify(result), /bedrock-session/);
  });

  it('Scenario: Given a Claude ID on Bedrock (other models), or a non-Claude ID on Claude Bedrock, when resolved then each is sent to the other provider', () => {
    assert.throws(
      () =>
        providerRequest({
          provider: 'bedrock-models',
          bedrockApiKey: 'b',
          model: 'us.anthropic.claude-sonnet-5-5',
        }),
      /Choose Amazon Bedrock under Claude for Claude models/,
    );
    assert.throws(
      () => providerRequest({ provider: 'bedrock', bedrockApiKey: 'b', model: 'meta.llama4-x' }),
      /Choose Bedrock \(other models\) for models other than Claude/,
    );
  });
});

describe('Feature: Microsoft Foundry', () => {
  it('Scenario: Given a resource and a key when each Foundry route is resolved then the OpenAI route uses /openai/v1 and Claude the /anthropic endpoint of that resource', () => {
    const resolve = provider =>
      providerRequest({
        provider,
        foundryApiKey: 'foundry-k',
        foundryResource: ' My-Foundry ',
        model: 'my-deployment',
      });
    assert.equal(resolve('foundry').baseUrl, 'https://my-foundry.services.ai.azure.com/openai/v1');
    assert.equal(
      resolve('foundry-claude').baseUrl,
      'https://my-foundry.services.ai.azure.com/anthropic',
    );
    assert.equal(resolve('foundry').key, 'foundry-k');
  });

  it('Scenario: Given a key but no resource when a Foundry run is resolved then Settings is asked for the resource name, with status 400', () => {
    assert.throws(
      () => providerRequest({ provider: 'foundry', foundryApiKey: 'k', model: 'd' }),
      error =>
        error.status === 400 &&
        error.message === 'Enter your Microsoft Foundry resource name in Settings',
    );
  });

  it('Scenario: Given a resource that is a URL, a host, a path or another bad name when resolved then it is refused before any host is built', () => {
    for (const foundryResource of [
      'https://my-foundry.services.ai.azure.com',
      'my-foundry.services.ai.azure.com',
      'evil.example/x',
      'my_foundry',
      '-foundry',
      'foundry-',
      'a',
      'x'.repeat(65),
      'my-foundry:443',
    ])
      assert.throws(
        () =>
          providerRequest({ provider: 'foundry', foundryApiKey: 'k', model: 'd', foundryResource }),
        /Enter a Microsoft Foundry resource name such as my-foundry/,
        foundryResource,
      );
  });

  it('Scenario: Given only the environment when a Foundry key is resolved then AZURE_FOUNDRY_API_KEY and AZURE_FOUNDRY_RESOURCE are used, and Claude also accepts ANTHROPIC_FOUNDRY_API_KEY', () => {
    const env = { AZURE_FOUNDRY_API_KEY: 'azure-k', AZURE_FOUNDRY_RESOURCE: 'res-one' };
    assert.deepEqual(catalog.configuredKey('foundry', '', { env, home }), {
      key: 'azure-k',
      source: 'AZURE_FOUNDRY_API_KEY',
      resource: 'res-one',
      baseUrl: 'https://res-one.services.ai.azure.com/openai/v1',
    });
    const claude = catalog.configuredKey('foundry-claude', '', {
      env: { ANTHROPIC_FOUNDRY_API_KEY: 'anthropic-k', ANTHROPIC_FOUNDRY_RESOURCE: 'res-two' },
      home,
    });
    assert.deepEqual(
      [claude.key, claude.source, claude.baseUrl],
      [
        'anthropic-k',
        'ANTHROPIC_FOUNDRY_API_KEY',
        'https://res-two.services.ai.azure.com/anthropic',
      ],
    );
    assert.equal(
      catalog.configuredKey('foundry', '', {
        env: { ANTHROPIC_FOUNDRY_API_KEY: 'anthropic-k' },
        home,
      }).key,
      '',
      'the OpenAI-compatible route reads no Anthropic variable',
    );
  });

  it('Scenario: Given a Foundry provider when Load models runs then no request is sent and the deployment name is entered by hand', async () => {
    const result = await listConfiguredModels(
      { provider: 'foundry', key: 'foundry-session', foundryResource: 'my-foundry' },
      { fetchImpl: () => assert.fail('Foundry has no key-only deployment list') },
    );
    assert.deepEqual(result, {
      source: 'session',
      models: [],
      manual: true,
      resource: 'my-foundry',
    });
  });

  it('Scenario: Given a Claude deployment in Foundry when a run starts then the request goes to the resource Messages endpoint with the key in X-Api-Key and API version 2023-06-01', async t => {
    const original = global.fetch;
    t.after(() => {
      global.fetch = original;
    });
    const { calls, fetchImpl } = recordingFetch({ error: { type: 'x' } }, 401);
    global.fetch = fetchImpl;
    const settings = providerRequest({
      provider: 'foundry-claude',
      foundryApiKey: 'foundry-claude-key',
      foundryResource: 'my-foundry',
      model: 'claude-opus-5-5',
    });
    await runModel({
      settings,
      systemPrompt: 'skills',
      userMessage: 'inspect',
      repoPath: os.tmpdir(),
      onEvent: () => {},
    }).catch(() => {});
    assert.ok(calls.length >= 1);
    const [call] = calls;
    assert.equal(call.url, 'https://my-foundry.services.ai.azure.com/anthropic/v1/messages');
    assert.equal(call.headers.get('x-api-key'), 'foundry-claude-key');
    assert.equal(call.headers.get('authorization'), null);
    assert.equal(call.headers.get('anthropic-version'), '2023-06-01');
  });
});

describe('Feature: the Foundry resource is a saved, non-secret preference', () => {
  it('Scenario: Given a resource name when preferences are saved then it is kept in lower case; a URL is refused; without one the field is left out', () => {
    const store = createModelPreferences(null);
    const base = { provider: 'foundry', models: { foundry: 'my-deployment' } };
    assert.equal(
      store.save({ ...base, foundryResource: 'My-Foundry' }).foundryResource,
      'my-foundry',
    );
    assert.throws(
      () => store.save({ ...base, foundryResource: 'https://my-foundry.services.ai.azure.com' }),
      /Enter a Microsoft Foundry resource name/,
    );
    assert.equal(Object.hasOwn(store.save(base), 'foundryResource'), false);
  });
});
