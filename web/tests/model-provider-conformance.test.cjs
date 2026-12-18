'use strict';

/**
 * Feature: every Workbench model provider meets the route contract.
 *
 * The expectations are a literal, reviewed table in this file (provider, session key field, protocol, owning
 * hosts, efforts), never values read from the descriptor under test: a provider added to the registry fails
 * until it has a row here, and a descriptor that reuses another provider's key field or host fails unless the
 * share is in the literal allowlists below. Each scenario runs against every registered provider, through the
 * public seams (providerRequest and runModel), with the credential variables cleared, HOME / USERPROFILE on a
 * decoy, adapters faked or global fetch stubbed, so nothing leaves the process.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { MODEL_PROVIDERS, modelProvider } = require('../lib/model-providers.cjs');
const { providerRequest, runModel } = require('../lib/pipeline.cjs');
const { normalizeEffort } = require('../lib/effort.cjs');
const { countMarkers } = require('./helpers/prompt-cache.cjs');
const { loadPatched } = require('./helpers/patched-module.cjs');
const { primeCopilotModels } = require('./helpers/copilot-models.cjs');

// Copilot runs look up how Copilot serves their model; the catalog already knows, so no request leaves the process.
before(() => primeCopilotModels({ m: 'chat-completions' }));

const LIB = path.resolve(__dirname, '..', 'lib');
const CLAUDE = ['low', 'medium', 'high', 'xhigh', 'max'];
const OPENAI = ['low', 'medium', 'high', 'xhigh'];
const BASIC = ['low', 'medium', 'high'];
const LMSTUDIO = 'http://127.0.0.1:1234/v1';

/**
 * The reviewed contract for each provider. host: the pattern its resolved base URL host must match (null: a CLI
 * that reaches its own host; 'user': the validated LM Studio URL). message: what it needs besides a key.
 */
const EXPECTED = {
  claude: {
    sessionKeyField: 'apiKey',
    protocol: 'messages',
    host: /^api\.anthropic\.com$/,
    efforts: CLAUDE,
    message: { model: 'm' },
  },
  'claude-code': {
    sessionKeyField: 'claudeCodeToken',
    protocol: 'claude-code',
    host: null,
    efforts: CLAUDE,
    message: { model: 'm' },
  },
  bedrock: {
    sessionKeyField: 'bedrockApiKey',
    protocol: 'messages',
    host: /^bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$/,
    efforts: CLAUDE,
    message: { model: 'm' },
  },
  'foundry-claude': {
    sessionKeyField: 'foundryApiKey',
    protocol: 'messages',
    host: /^my-foundry\.services\.ai\.azure\.com$/,
    efforts: CLAUDE,
    message: { model: 'm', foundryResource: 'my-foundry' },
  },
  daybreak: {
    sessionKeyField: 'openaiApiKey',
    protocol: 'responses',
    host: /^api\.openai\.com$/,
    efforts: OPENAI,
    message: { model: 'gpt-6-sol' },
  },
  'daybreak-bedrock': {
    sessionKeyField: 'bedrockApiKey',
    protocol: 'responses',
    host: /^bedrock-mantle\.us-east-2\.api\.aws$/,
    efforts: OPENAI,
    message: { model: 'openai.gpt-daybreak-blue-5.6-sol' },
  },
  openai: {
    sessionKeyField: 'openaiApiKey',
    protocol: 'chat-completions',
    host: /^api\.openai\.com$/,
    efforts: OPENAI,
    message: { model: 'm' },
  },
  gemini: {
    sessionKeyField: 'geminiApiKey',
    protocol: 'chat-completions',
    host: /^generativelanguage\.googleapis\.com$/,
    efforts: BASIC,
    message: { model: 'm' },
  },
  grok: {
    sessionKeyField: 'xaiApiKey',
    protocol: 'chat-completions',
    host: /^api\.grok\.com$/,
    efforts: OPENAI,
    message: { model: 'm' },
  },
  'bedrock-models': {
    sessionKeyField: 'bedrockApiKey',
    protocol: 'chat-completions',
    host: /^bedrock-mantle\.[a-z0-9-]+\.api\.aws$/,
    efforts: BASIC,
    message: { model: 'm' },
  },
  foundry: {
    sessionKeyField: 'foundryApiKey',
    protocol: 'chat-completions',
    host: /^my-foundry\.services\.ai\.azure\.com$/,
    efforts: BASIC,
    message: { model: 'm', foundryResource: 'my-foundry' },
  },
  copilot: {
    sessionKeyField: 'copilotToken',
    protocol: 'chat-completions',
    host: /^api\.githubcopilot\.com$/,
    efforts: BASIC,
    message: { model: 'm' },
  },
  codex: {
    sessionKeyField: null,
    protocol: 'codex',
    host: null,
    efforts: OPENAI,
    message: { model: 'm' },
  },
  lmstudio: {
    sessionKeyField: null,
    protocol: 'chat-completions',
    host: 'user',
    efforts: BASIC,
    message: { model: 'm', lmstudioUrl: LMSTUDIO },
  },
};
/** The only key fields and hosts two providers may share: the same vendor account behind two routes. */
const SHARED_FIELDS = {
  openaiApiKey: ['daybreak', 'openai'],
  bedrockApiKey: ['bedrock', 'bedrock-models', 'daybreak-bedrock'],
  foundryApiKey: ['foundry', 'foundry-claude'],
};
const SHARED_HOSTS = {
  'api.openai.com': ['daybreak', 'openai'],
  // One Foundry resource serves its OpenAI-compatible API and Claude's Messages API.
  'my-foundry.services.ai.azure.com': ['foundry', 'foundry-claude'],
};
/** The adapter each protocol must reach. */
const PROTOCOL_ADAPTER = {
  messages: 'runClaude',
  'chat-completions': 'runOpenAi',
  responses: 'runResponses',
  'claude-code': 'runClaudeCode',
  codex: 'runCodex',
};
/** A distinct sentinel per session key field, derived from EXPECTED, so a new provider needs only its row. */
const SENTINELS = Object.fromEntries(
  Object.values(EXPECTED)
    .map(row => row.sessionKeyField)
    .filter(field => field !== null)
    .map(field => [field, `sentinel-${field}`]),
);

const CLEARED = [
  'ANTHROPIC_API_KEY',
  'ANTHROPIC_AUTH_TOKEN',
  'ANTHROPIC_BASE_URL',
  'OPENAI_API_KEY',
  'CODEX_HOME',
  'GEMINI_API_KEY',
  'GOOGLE_API_KEY',
  'COPILOT_GITHUB_TOKEN',
  'GH_TOKEN',
  'GITHUB_TOKEN',
  'AWS_BEARER_TOKEN_BEDROCK',
  'BEDROCK_API_KEY',
  'XAI_API_KEY',
  'AZURE_FOUNDRY_API_KEY',
  'ANTHROPIC_FOUNDRY_API_KEY',
  'AZURE_FOUNDRY_RESOURCE',
  'ANTHROPIC_FOUNDRY_RESOURCE',
  'AWS_REGION',
  'AWS_DEFAULT_REGION',
  'THREATLINT_SCAN_MODEL',
  'THREATLINT_GENERAL_MODEL',
  'THREATLINT_HOME',
];
const saved = {};
let decoy;
before(() => {
  for (const name of [...CLEARED, 'HOME', 'USERPROFILE']) saved[name] = process.env[name];
  for (const name of CLEARED) delete process.env[name];
  decoy = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-conformance-'));
  process.env.HOME = decoy;
  process.env.USERPROFILE = decoy;
});
after(() => {
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  fs.rmSync(decoy, { recursive: true, force: true, maxRetries: 10 });
});

const resolve = (provider, extra = {}) =>
  providerRequest({ ...SENTINELS, ...EXPECTED[provider].message, ...extra, provider });

/** Fails when a key field is used by more than one provider, unless SHARED_FIELDS allows exactly that set. */
function assertKeyFieldsOwned(fieldByProvider) {
  const users = {};
  for (const [provider, field] of Object.entries(fieldByProvider))
    if (field !== null) (users[field] ||= []).push(provider);
  for (const [field, providers] of Object.entries(users))
    if (providers.length > 1)
      assert.deepEqual(
        [...providers].sort(),
        SHARED_FIELDS[field] || [providers[0]],
        `${field} is shared by ${providers.join(', ')}`,
      );
}

/** Fails when a resolved host is used by more than one provider, unless SHARED_HOSTS allows exactly that set. */
function assertHostsOwned(hostByProvider) {
  const users = {};
  for (const [provider, host] of Object.entries(hostByProvider))
    (users[host] ||= []).push(provider);
  for (const [host, providers] of Object.entries(users))
    if (providers.length > 1)
      assert.deepEqual(
        [...providers].sort(),
        SHARED_HOSTS[host] || [providers[0]],
        `${host} is shared by ${providers.join(', ')}`,
      );
}

describe('Feature: every registered provider has a reviewed contract row', () => {
  it('Scenario: Given the registry when its ids are compared with the literal contract table then they are the same providers in the same order', () => {
    assert.deepEqual(
      [...MODEL_PROVIDERS],
      Object.keys(EXPECTED),
      "Add the provider's row to EXPECTED in web/tests/model-provider-conformance.test.cjs, in registry order",
    );
  });

  it('Scenario: Given each descriptor when compared with its row then its session key field, protocol and efforts match', () => {
    for (const provider of MODEL_PROVIDERS) {
      const descriptor = modelProvider(provider);
      const row = EXPECTED[provider];
      assert.equal(descriptor.sessionKeyField, row.sessionKeyField, provider);
      assert.equal(descriptor.protocol, row.protocol, provider);
      assert.deepEqual([...descriptor.efforts], row.efforts, provider);
      assert.equal(descriptor.origin === null, row.host === null, provider);
    }
  });

  it('Scenario: Given the descriptors when key fields are compared then no field is shared outside the allowlist', () => {
    assertKeyFieldsOwned(
      Object.fromEntries(MODEL_PROVIDERS.map(id => [id, modelProvider(id).sessionKeyField])),
    );
  });

  it('Scenario: Given a synthetic registry where a newcomer reuses another provider key field or host when checked then the check fails', () => {
    assert.throws(() => assertKeyFieldsOwned({ openai: 'openaiApiKey', newcomer: 'openaiApiKey' }));
    assert.throws(() => assertKeyFieldsOwned({ claude: 'apiKey', newcomer: 'apiKey' }));
    assert.throws(() =>
      assertHostsOwned({
        openai: 'api.openai.com',
        daybreak: 'api.openai.com',
        x: 'api.openai.com',
      }),
    );
    assert.throws(() => assertHostsOwned({ claude: 'api.anthropic.com', x: 'api.anthropic.com' }));
    assert.doesNotThrow(() =>
      assertKeyFieldsOwned({ openai: 'openaiApiKey', daybreak: 'openaiApiKey' }),
    );
  });
});

describe('Feature: credential isolation', () => {
  it('Scenario: Given every session key field set to a distinct sentinel when each provider is resolved then its key is its own row field sentinel and no other sentinel appears', () => {
    for (const provider of MODEL_PROVIDERS) {
      const settings = resolve(provider);
      const field = EXPECTED[provider].sessionKeyField;
      assert.equal(settings.key, field === null ? null : SENTINELS[field], provider);
      const text = JSON.stringify(settings);
      for (const [name, sentinel] of Object.entries(SENTINELS))
        if (name !== field) assert.ok(!text.includes(sentinel), `${provider} leaks ${name}`);
    }
  });

  it('Scenario: Given no credential anywhere when each keyed provider is resolved then it is refused with its own message, Daybreak uses Codex with no key and no base URL, and Claude Code uses its own login with no key', () => {
    for (const provider of MODEL_PROVIDERS) {
      const message = { ...EXPECTED[provider].message, provider };
      const descriptor = modelProvider(provider);
      if (descriptor.sessionKeyField === null) assert.equal(providerRequest(message).key, null);
      else if (provider === 'daybreak') {
        const settings = providerRequest(message);
        assert.deepEqual(
          [settings.key, settings.baseUrl, settings.transport],
          [null, null, 'codex'],
        );
      } else if (provider === 'claude-code') {
        const settings = providerRequest(message);
        assert.deepEqual(
          [settings.key, settings.baseUrl, settings.transport],
          [null, null, undefined],
        );
      } else
        assert.throws(
          () => providerRequest(message),
          error => error.message === descriptor.missingKey && error.status === 400,
          provider,
        );
    }
  });
});

describe('Feature: routing is chosen by the server, never the client', () => {
  it('Scenario: Given a message carrying baseUrl, headers, transport, bedrock, fetch and override when each provider is resolved then the settings are the same as without them', () => {
    const injected = {
      baseUrl: 'https://attacker.example',
      headers: { 'X-Injected': '1' },
      transport: 'codex',
      bedrock: true,
      fetch: 'attacker',
      override: 'attacker',
    };
    for (const provider of MODEL_PROVIDERS)
      assert.deepEqual(resolve(provider, injected), resolve(provider), provider);
  });
});

describe('Feature: host ownership', () => {
  it('Scenario: Given a session key when each provider is resolved then its base URL host matches its own row, CLI routes have none, and no host is shared outside the allowlist', () => {
    const hosts = {};
    for (const provider of MODEL_PROVIDERS) {
      const { host } = EXPECTED[provider];
      const settings = resolve(provider);
      if (host === null) {
        assert.equal(settings.baseUrl, null, provider);
        continue;
      }
      assert.equal(typeof settings.baseUrl, 'string', provider);
      const url = new URL(settings.baseUrl);
      if (host === 'user') assert.equal(settings.baseUrl, LMSTUDIO, provider);
      else {
        assert.equal(url.protocol, 'https:', provider);
        assert.match(url.host, host, provider);
      }
      hosts[provider] = url.host;
    }
    assertHostsOwned(hosts);
    for (const region of ['us-west-2', 'cn-north-1'])
      assert.match(
        new URL(resolve('bedrock', { bedrockRegion: region }).baseUrl).host,
        EXPECTED.bedrock.host,
      );
  });

  it('Scenario: Given LM Studio with a remote HTTP URL when resolved then it is refused', () => {
    assert.throws(
      () => resolve('lmstudio', { lmstudioUrl: 'http://attacker.example/v1' }),
      /Remote model servers must use HTTPS/,
    );
  });
});

describe('Feature: efforts', () => {
  it('Scenario: Given each provider when every known level is normalised then exactly its row levels and the default are accepted', () => {
    for (const provider of MODEL_PROVIDERS) {
      assert.equal(normalizeEffort(provider, ''), '', provider);
      for (const level of CLAUDE)
        assert.equal(
          normalizeEffort(provider, level),
          EXPECTED[provider].efforts.includes(level) ? level : null,
          `${provider} ${level}`,
        );
    }
  });
});

/** A private pipeline whose five adapters record their call instead of running. */
function recordingPipeline() {
  const calls = [];
  const fake = runner => async args => {
    calls.push({ runner, args });
    return 'report';
  };
  const pipeline = loadPatched(path.join(LIB, 'pipeline.cjs'), [], {
    requires: {
      [path.join(LIB, 'providers.cjs')]: {
        ...require('../lib/providers.cjs'),
        runClaude: fake('runClaude'),
        runOpenAi: fake('runOpenAi'),
        runResponses: fake('runResponses'),
      },
      [path.join(LIB, 'claude-code.cjs')]: {
        ...require('../lib/claude-code.cjs'),
        runClaudeCode: fake('runClaudeCode'),
      },
      [path.join(LIB, 'codex.cjs')]: { ...require('../lib/codex.cjs'), runCodex: fake('runCodex') },
    },
  });
  return { pipeline, calls };
}
const runArgs = settings => ({
  settings,
  systemPrompt: 'skills',
  userMessage: 'inspect',
  repoPath: os.tmpdir(),
  onEvent: () => {},
});

describe('Feature: protocol dispatch', () => {
  it('Scenario: Given settings for each provider and no override when runModel runs then exactly the adapter for its row protocol is called', async () => {
    for (const provider of MODEL_PROVIDERS) {
      const { pipeline, calls } = recordingPipeline();
      await pipeline.runModel(runArgs(resolve(provider)));
      assert.deepEqual(
        calls.map(call => call.runner),
        [PROTOCOL_ADAPTER[EXPECTED[provider].protocol]],
        provider,
      );
    }
  });

  it('Scenario: Given settings whose provider is not registered and no override when runModel runs then it is refused and no adapter is called', async () => {
    const { pipeline, calls } = recordingPipeline();
    await assert.rejects(
      pipeline.runModel(
        runArgs({ provider: 'newcomer', key: 'k', model: 'm', baseUrl: 'https://x' }),
      ),
      /Unknown model provider/,
    );
    assert.deepEqual(calls, []);
  });
});

describe('Feature: prompt-cache markers stay on the Messages protocol', () => {
  it('Scenario: Given each HTTP provider and a stubbed fetch when runModel runs then only a messages provider sends cache_control, as one marker on the system block, and only daybreak sends access_programs', async t => {
    const original = global.fetch;
    t.after(() => {
      global.fetch = original;
    });
    for (const provider of MODEL_PROVIDERS) {
      const { protocol } = EXPECTED[provider];
      if (!['messages', 'chat-completions', 'responses'].includes(protocol)) continue;
      const bodies = [];
      global.fetch = async (_url, init) => {
        bodies.push(JSON.parse(init.body));
        // A refusal ends the run at once; only the first request body matters here.
        return new Response(JSON.stringify({ error: { type: 'x' } }), {
          status: 401,
          headers: { 'content-type': 'application/json' },
        });
      };
      await runModel(runArgs(resolve(provider))).catch(() => {});
      assert.ok(bodies.length >= 1, provider);
      // The Daybreak access program is opt-in: no other provider, whatever its protocol, sends it to its host.
      assert.deepEqual(
        bodies[0].access_programs,
        provider === 'daybreak' ? { cyber: 'daybreak_blue' } : undefined,
        `${provider} access_programs`,
      );
      if (protocol === 'messages') {
        assert.equal(countMarkers(bodies[0].system), 1, provider);
        assert.match(
          JSON.stringify(bodies[0].system),
          /"cache_control":\{"type":"ephemeral"/,
          provider,
        );
      } else {
        for (const body of bodies) assert.equal(countMarkers(body), 0, provider);
      }
    }
  });
});
