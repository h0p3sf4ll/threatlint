'use strict';

/**
 * Feature: each Workbench model provider resolves its own credential, model and host.
 *
 * Characterization pins for providerRequest across all fourteen model providers, written before the
 * route registry replaced its per-provider maps. Every scenario runs with the credential variables
 * cleared and HOME / USERPROFILE pointed at a decoy folder, so the developer's own keys, Claude
 * settings, Codex login and model policy never take part. Copilot's "no token" case runs in a fresh
 * child process, because the GitHub CLI token cache is module state.
 *
 * runModel's dispatch is pinned on a private copy of pipeline.cjs whose adapters are recording fakes
 * (helpers/patched-module.cjs), so no CLI is started and no request is sent; the HTTP adapters are
 * also pinned end to end against a stubbed global fetch.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { providerRequest, runModel } = require('../lib/pipeline.cjs');
const { defaultModel } = require('../lib/model-policy.cjs');
const { normalizeEffort } = require('../lib/effort.cjs');
const { credentialSources } = require('../lib/model-catalog.cjs');
const { loadPatched } = require('./helpers/patched-module.cjs');
const { primeCopilotModels } = require('./helpers/copilot-models.cjs');
const { unhandledRejectionsDuring, barrier } = require('./helpers/concurrent-probes.cjs');
const { HttpError } = require('../lib/http.cjs');

// Copilot runs look up how Copilot serves their model; the catalog already knows, so no request leaves the process.
before(() => primeCopilotModels({ m: 'chat-completions', 'gpt-6-sol': 'responses' }));

const WEB = path.resolve(__dirname, '..');
const LIB = path.join(WEB, 'lib');

/** Every variable providerRequest, configuredKey, bedrock.cjs or model-policy.cjs reads. */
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
  'AWS_REGION',
  'AWS_DEFAULT_REGION',
  'THREATLINT_SCAN_MODEL',
  'THREATLINT_GENERAL_MODEL',
  'THREATLINT_HOME',
];

const temporary = [];
const saved = {};
before(() => {
  for (const name of [...CLEARED, 'HOME', 'USERPROFILE']) saved[name] = process.env[name];
  for (const name of CLEARED) delete process.env[name];
  useHome();
});
after(() => {
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  for (const dir of temporary) fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10 });
});

/** Points HOME and USERPROFILE at a fresh decoy, optionally with a ~/.claude/settings.json env block. */
function useHome(settingsEnv = null) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-routes-'));
  temporary.push(dir);
  if (settingsEnv) {
    fs.mkdirSync(path.join(dir, '.claude'));
    fs.writeFileSync(
      path.join(dir, '.claude', 'settings.json'),
      JSON.stringify({ env: settingsEnv }),
    );
  }
  process.env.HOME = dir;
  process.env.USERPROFILE = dir;
  return dir;
}

/** Runs work with the given variables set (and a fresh decoy home), then clears them again. */
function withEnv(values, work, settingsEnv = null) {
  useHome(settingsEnv);
  Object.assign(process.env, values);
  try {
    return work();
  } finally {
    for (const name of Object.keys(values)) delete process.env[name];
    useHome();
  }
}

const SESSION = Object.freeze({
  apiKey: 'sk-ant-session',
  bedrockApiKey: 'bedrock-session',
  openaiApiKey: 'sk-openai-session',
  geminiApiKey: 'gemini-session',
  copilotToken: 'ghp_copilot-session',
});
const ENVIRONMENT = Object.freeze({
  ANTHROPIC_API_KEY: 'env-anthropic',
  AWS_BEARER_TOKEN_BEDROCK: 'env-bedrock',
  OPENAI_API_KEY: 'env-openai',
  GEMINI_API_KEY: 'env-gemini',
  COPILOT_GITHUB_TOKEN: 'env-copilot',
});
const COPILOT_HEADERS = {
  'Copilot-Integration-Id': 'vscode-chat',
  'Editor-Version': 'Threatlint/1.0',
};
const BEDROCK_US_EAST_1 = 'https://bedrock-runtime.us-east-1.amazonaws.com/anthropic';
const MANTLE = 'https://bedrock-mantle.us-east-2.api.aws/openai/v1';
const LMSTUDIO = 'http://127.0.0.1:1234/v1';

/** What each provider needs besides a key to resolve, and what it resolves to (key filled in per case). */
const ROUTES = {
  claude: { message: { model: 'm' }, baseUrl: 'https://api.anthropic.com', model: 'm' },
  'claude-code': { message: { model: 'm' }, baseUrl: null, model: 'm', keyless: true },
  bedrock: { message: { model: 'm' }, baseUrl: BEDROCK_US_EAST_1, model: 'm' },
  daybreak: {
    message: { model: 'gpt-6-sol' },
    baseUrl: 'https://api.openai.com/v1',
    model: 'gpt-6-sol',
  },
  'daybreak-bedrock': {
    message: { model: 'openai.gpt-daybreak-blue-5.6-sol' },
    baseUrl: MANTLE,
    model: 'openai.gpt-daybreak-blue-5.6-sol',
  },
  openai: { message: { model: 'm' }, baseUrl: 'https://api.openai.com/v1', model: 'm' },
  gemini: {
    message: { model: 'm' },
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    model: 'm',
  },
  copilot: {
    message: { model: 'm' },
    baseUrl: 'https://api.githubcopilot.com',
    model: 'm',
    headers: COPILOT_HEADERS,
  },
  codex: { message: { model: 'm' }, baseUrl: null, model: 'm', keyless: true },
  lmstudio: {
    message: { model: 'm', lmstudioUrl: LMSTUDIO },
    baseUrl: LMSTUDIO,
    model: 'm',
    keyless: true,
  },
};
const SESSION_KEY = {
  claude: SESSION.apiKey,
  bedrock: SESSION.bedrockApiKey,
  daybreak: SESSION.openaiApiKey,
  'daybreak-bedrock': SESSION.bedrockApiKey,
  openai: SESSION.openaiApiKey,
  gemini: SESSION.geminiApiKey,
  copilot: SESSION.copilotToken,
};
const ENVIRONMENT_KEY = {
  claude: 'env-anthropic',
  bedrock: 'env-bedrock',
  daybreak: 'env-openai',
  'daybreak-bedrock': 'env-bedrock',
  openai: 'env-openai',
  gemini: 'env-gemini',
  copilot: 'env-copilot',
};

const expected = (provider, key) => ({
  provider,
  key,
  bearer: false,
  model: ROUTES[provider].model,
  baseUrl: ROUTES[provider].baseUrl,
  daybreakBlue: false,
  headers: ROUTES[provider].headers,
});
const refused = message => error => error.message === message && error.status === 400;
const NO_KEY = 'Add a provider API key in Settings or configure the server environment';
const NO_MODEL = 'Choose a model in Settings before running';
const NO_EFFORT = 'Choose a supported effort level for this provider in Settings';

describe('Feature: providerRequest resolves each model provider to its own key and host', () => {
  it('Scenario: Given every session key field set when each provider is resolved then it returns exactly its own key, model and host', () => {
    for (const [provider, route] of Object.entries(ROUTES)) {
      const settings = providerRequest({ ...SESSION, ...route.message, provider });
      assert.deepEqual(
        settings,
        expected(provider, route.keyless ? null : SESSION_KEY[provider]),
        provider,
      );
      assert.deepEqual(
        Object.keys(settings),
        ['provider', 'key', 'bearer', 'model', 'baseUrl', 'daybreakBlue', 'headers'],
        `${provider}: own keys`,
      );
    }
  });

  it('Scenario: Given only environment credentials when each provider is resolved then it takes its own variable', () => {
    withEnv(ENVIRONMENT, () => {
      for (const [provider, route] of Object.entries(ROUTES)) {
        const settings = providerRequest({ ...route.message, provider });
        assert.deepEqual(
          settings,
          expected(provider, route.keyless ? null : ENVIRONMENT_KEY[provider]),
          provider,
        );
      }
    });
  });

  it('Scenario: Given no credential anywhere when each keyed provider is resolved then it is refused, except Daybreak which falls back to the Codex login', () => {
    for (const [provider, route] of Object.entries(ROUTES)) {
      const message = { ...route.message, provider };
      if (route.keyless) {
        assert.deepEqual(providerRequest(message), expected(provider, null), provider);
      } else if (provider === 'daybreak') {
        assert.deepEqual(providerRequest(message), {
          provider: 'daybreak',
          key: null,
          bearer: false,
          model: 'gpt-6-sol',
          baseUrl: null,
          transport: 'codex',
          daybreakBlue: true,
          headers: undefined,
        });
      } else if (provider !== 'copilot') {
        assert.throws(() => providerRequest(message), refused(NO_KEY), provider);
      }
    }
  });

  it('Scenario: Given no Copilot token in a fresh process when Copilot is resolved then the GitHub CLI sign-in message is shown', t => {
    const decoy = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-copilot-'));
    t.after(() => fs.rmSync(decoy, { recursive: true, force: true, maxRetries: 10 }));
    const env = { ...process.env, HOME: decoy, USERPROFILE: decoy };
    for (const name of [...CLEARED, 'NODE_TEST_CONTEXT']) delete env[name];
    const child = spawnSync(
      process.execPath,
      [
        '-e',
        `const { providerRequest } = require('./lib/pipeline.cjs');
         try { providerRequest({ provider: 'copilot', model: 'm' }); console.log('{}'); }
         catch (error) { console.log(JSON.stringify({ message: error.message, status: error.status })); }`,
      ],
      { cwd: WEB, env, encoding: 'utf8', timeout: 60_000 },
    );
    assert.equal(child.status, 0, child.stderr);
    assert.deepEqual(JSON.parse(child.stdout.trim().split('\n').at(-1)), {
      message:
        'Sign in with the GitHub CLI (gh auth login) or enter a GitHub token with Copilot access in Settings',
      status: 400,
    });
  });

  it('Scenario: Given ANTHROPIC_BASE_URL in the environment or in ~/.claude/settings.json when Claude is resolved then the gateway is the base URL for a session, environment or settings key', () => {
    const gateway = 'https://gateway.example';
    withEnv({ ANTHROPIC_BASE_URL: gateway }, () => {
      assert.equal(
        providerRequest({ provider: 'claude', apiKey: 'k', model: 'm' }).baseUrl,
        gateway,
      );
    });
    withEnv({ ANTHROPIC_BASE_URL: gateway, ANTHROPIC_API_KEY: 'env-anthropic' }, () => {
      const settings = providerRequest({ provider: 'claude', model: 'm' });
      assert.deepEqual([settings.key, settings.baseUrl], ['env-anthropic', gateway]);
    });
    withEnv(
      {},
      () => {
        const settings = providerRequest({ provider: 'claude', model: 'm' });
        assert.deepEqual(
          [settings.key, settings.bearer, settings.baseUrl],
          ['settings-token', true, gateway],
        );
      },
      { ANTHROPIC_BASE_URL: gateway, ANTHROPIC_AUTH_TOKEN: 'settings-token' },
    );
  });

  it('Scenario: Given a Bedrock region when Bedrock is resolved then the host is that region in its own AWS partition', () => {
    const host = region =>
      new URL(
        providerRequest({
          provider: 'bedrock',
          bedrockApiKey: 'k',
          bedrockRegion: region,
          model: 'm',
        }).baseUrl,
      ).host;
    assert.equal(host('us-west-2'), 'bedrock-runtime.us-west-2.amazonaws.com');
    assert.equal(host('cn-north-1'), 'bedrock-runtime.cn-north-1.amazonaws.com.cn');
  });
});

describe('Feature: a missing provider means Claude and reads only Claude key field', () => {
  it('Scenario: Given provider undefined, empty or null when the request is resolved then it is the Claude route with apiKey only', () => {
    for (const provider of [undefined, '', null]) {
      const settings = providerRequest({ ...SESSION, provider, model: 'm' });
      assert.deepEqual(settings, expected('claude', 'sk-ant-session'), String(provider));
      const { apiKey: _ignored, ...others } = SESSION;
      assert.throws(
        () => providerRequest({ ...others, provider, model: 'm' }),
        refused(NO_KEY),
        `${provider}: never another field`,
      );
    }
  });
});

describe('Feature: providerRequest checks in a fixed order and names each refusal', () => {
  it('Scenario: Given an unregistered provider with every other field wrong when resolved then the provider is refused first', () => {
    for (const provider of [
      'gitlab',
      'Claude',
      'claude ',
      'constructor',
      'toString',
      '__proto__',
    ]) {
      assert.throws(
        () => providerRequest({ provider, model: '', effort: 'bogus', bedrockRegion: 'nope' }),
        refused('Unknown model provider'),
        provider,
      );
    }
  });

  it('Scenario: Given an invalid Bedrock region with no key, model or effort when Bedrock is resolved then the region error comes first', () => {
    assert.throws(
      () =>
        providerRequest({
          provider: 'bedrock',
          bedrockRegion: 'not a region',
          model: '',
          effort: 'bogus',
        }),
      refused('Enter an AWS region such as us-east-1'),
    );
    assert.throws(
      () =>
        providerRequest({
          provider: 'daybreak-bedrock',
          bedrockRegion: 'us-west-2',
          model: 'x',
          effort: 'bogus',
        }),
      refused('Daybreak Blue on Bedrock is available in us-east-2; choose that AWS region'),
    );
  });

  it('Scenario: Given an invalid Bedrock region when a keyless provider is resolved then the region is ignored', () => {
    for (const provider of ['claude-code', 'codex', 'lmstudio']) {
      const settings = providerRequest({
        ...ROUTES[provider].message,
        provider,
        bedrockRegion: 'not a region',
      });
      assert.deepEqual(settings, expected(provider, null), provider);
    }
  });

  it('Scenario: Given no key and no model when a keyed provider is resolved then the missing key is named before the model', () => {
    assert.throws(
      () => providerRequest({ provider: 'openai', model: '', effort: 'bogus' }),
      refused(NO_KEY),
    );
  });

  it('Scenario: Given a key, a blank model and a bad effort when resolved then the model is named before the effort', () => {
    assert.throws(
      () => providerRequest({ provider: 'openai', openaiApiKey: 'k', model: ' ', effort: 'bogus' }),
      refused(NO_MODEL),
    );
    assert.throws(
      () => providerRequest({ provider: 'openai', openaiApiKey: 'k' }),
      refused(NO_MODEL),
    );
    assert.throws(
      () => providerRequest({ provider: 'claude', apiKey: 'k', model: 5 }),
      refused(NO_MODEL),
    );
  });

  it('Scenario: Given a model over 200 characters when resolved then it is refused, before any Daybreak lock', () => {
    const long = 'x'.repeat(201);
    assert.throws(
      () => providerRequest({ provider: 'openai', openaiApiKey: 'k', model: long }),
      refused(NO_MODEL),
    );
    assert.throws(
      () => providerRequest({ provider: 'daybreak', openaiApiKey: 'k', model: long }),
      refused(NO_MODEL),
    );
    assert.equal(
      providerRequest({ provider: 'openai', openaiApiKey: 'k', model: 'x'.repeat(200) }).model
        .length,
      200,
    );
  });

  it('Scenario: Given a model a provider does not offer and a bad effort when resolved then its model lock is named before the effort', () => {
    assert.throws(
      () =>
        providerRequest({
          provider: 'daybreak',
          openaiApiKey: 'k',
          model: 'gpt-other',
          effort: 'bogus',
        }),
      refused('Daybreak Blue through OpenAI uses gpt-6-sol'),
    );
    assert.throws(
      () =>
        providerRequest({
          provider: 'daybreak-bedrock',
          bedrockApiKey: 'k',
          model: 'x',
          effort: 'bogus',
        }),
      refused('Choose the Daybreak Blue Bedrock model'),
    );
    assert.throws(
      () =>
        providerRequest({
          provider: 'bedrock',
          bedrockApiKey: 'k',
          model: ' openai.gpt-x',
          effort: 'bogus',
        }),
      refused('Choose Bedrock (other models) for models other than Claude'),
    );
    assert.throws(
      () =>
        providerRequest({
          provider: 'bedrock',
          bedrockApiKey: 'k',
          model: 'us.openai.gpt-daybreak-blue-5.6-sol',
          effort: 'bogus',
        }),
      refused('Choose Daybreak Blue on Bedrock for the Daybreak Blue model'),
    );
    assert.throws(
      () =>
        providerRequest({
          provider: 'bedrock-models',
          bedrockApiKey: 'k',
          model: 'global.anthropic.claude-opus-5-5',
          effort: 'bogus',
        }),
      refused('Choose Amazon Bedrock under Claude for Claude models'),
    );
  });

  it('Scenario: Given Claude on Bedrock with a Claude ID, a cross-region profile, an ARN or a bare ID when resolved then each is accepted', () => {
    for (const model of [
      'anthropic.claude-opus-5-5',
      'us.anthropic.claude-sonnet-5-5',
      'global.anthropic.claude-haiku-5-5',
      'arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc',
      'claude-opus-5-5',
    ])
      assert.equal(
        providerRequest({ provider: 'bedrock', bedrockApiKey: 'k', model }).model,
        model,
      );
  });

  it('Scenario: Given an unsupported effort and a remote HTTP LM Studio URL when resolved then the effort is named before the URL', () => {
    assert.throws(
      () =>
        providerRequest({
          provider: 'lmstudio',
          model: 'local',
          effort: 'xhigh',
          lmstudioUrl: 'http://attacker.example/v1',
        }),
      refused(NO_EFFORT),
    );
  });

  it('Scenario: Given a supported effort in any case when resolved then it is normalised and returned', () => {
    const settings = providerRequest({
      provider: 'claude',
      apiKey: 'k',
      model: 'm',
      effort: ' MAX ',
    });
    assert.equal(settings.effort, 'max');
    assert.deepEqual(Object.keys(settings), [
      'provider',
      'key',
      'bearer',
      'model',
      'effort',
      'baseUrl',
      'daybreakBlue',
      'headers',
    ]);
  });
});

describe('Feature: per-provider model rules', () => {
  it('Scenario: Given LM Studio with lmstudioModel and model when resolved then lmstudioModel wins and model is the fallback', () => {
    const base = { provider: 'lmstudio', lmstudioUrl: LMSTUDIO };
    assert.equal(providerRequest({ ...base, lmstudioModel: 'a', model: 'b' }).model, 'a');
    assert.equal(providerRequest({ ...base, lmstudioModel: '', model: 'b' }).model, 'b');
  });

  it('Scenario: Given Codex with an empty model when resolved then the CLI default is kept, and Daybreak selection picks gpt-6-sol', () => {
    assert.equal(providerRequest({ provider: 'codex', model: '' }).model, '');
    assert.equal(providerRequest({ provider: 'codex' }).model, '');
    assert.equal(providerRequest({ provider: 'codex', model: ' x ' }).model, 'x');
    const daybreak = providerRequest({ provider: 'codex', codexDaybreak: true });
    assert.deepEqual([daybreak.model, daybreak.daybreakBlue], ['gpt-6-sol', true]);
    assert.equal(providerRequest({ provider: 'codex', codexDaybreak: 'yes' }).daybreakBlue, false);
  });

  it('Scenario: Given Claude or Claude Code with a blank model when resolved then the policy default for the purpose is used', () => {
    for (const provider of ['claude', 'claude-code']) {
      for (const model of [undefined, null, '', '   ']) {
        const message = { provider, apiKey: 'k', model };
        assert.equal(
          providerRequest(message).model,
          defaultModel('review'),
          `${provider} ${model}`,
        );
        assert.equal(
          providerRequest(message, 'chat').model,
          defaultModel('chat'),
          `${provider} ${model}`,
        );
      }
      assert.equal(providerRequest({ provider, apiKey: 'k', model: ' chosen ' }).model, 'chosen');
    }
  });

  it('Scenario: Given Daybreak with no model when resolved then each Daybreak route takes its only model', () => {
    assert.equal(providerRequest({ provider: 'daybreak', openaiApiKey: 'k' }).model, 'gpt-6-sol');
    assert.equal(
      providerRequest({ provider: 'daybreak-bedrock', bedrockApiKey: 'k' }).model,
      'openai.gpt-daybreak-blue-5.6-sol',
    );
  });
});

/** A private pipeline whose five adapters record their call instead of running, with optional source edits. */
function recordingPipeline(edits = []) {
  const calls = [];
  const fake = runner => async args => {
    calls.push({ runner, args });
    return `report from ${runner}`;
  };
  const pipeline = loadPatched(path.join(LIB, 'pipeline.cjs'), edits, {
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

const runArgs = (settings, extra = {}) => ({
  settings,
  systemPrompt: 'skills',
  userMessage: 'inspect',
  repoPath: os.tmpdir(),
  onEvent: () => {},
  ...extra,
});
const ROUTED = [
  'key',
  'bearer',
  'headers',
  'model',
  'effort',
  'baseUrl',
  'bedrock',
  'daybreakBlue',
  'accessProgram',
];
const pick = (args, fields) => Object.fromEntries(fields.map(field => [field, args[field]]));

/** The adapter each provider reaches and the arguments it is given, for the session-key settings. */
const DISPATCH = {
  claude: ['runClaude', {}],
  'claude-code': ['runClaudeCode', {}],
  bedrock: ['runClaude', { bedrock: true }],
  daybreak: ['runResponses', { accessProgram: 'daybreak_blue' }],
  'daybreak-bedrock': ['runResponses', {}],
  openai: ['runOpenAi', {}],
  gemini: ['runOpenAi', {}],
  copilot: ['runOpenAi', {}],
  codex: ['runCodex', {}],
  lmstudio: ['runOpenAi', {}],
};
const dispatched = (provider, changes = {}) => ({
  key: ROUTES[provider].keyless ? null : SESSION_KEY[provider],
  bearer: false,
  headers: ROUTES[provider].headers,
  model: ROUTES[provider].model,
  effort: '',
  baseUrl: ROUTES[provider].baseUrl,
  bedrock: false,
  daybreakBlue: false,
  accessProgram: '',
  ...changes,
});

describe('Feature: runModel sends each provider to its own adapter', () => {
  it('Scenario: Given Copilot settings for a model Copilot serves only through its Responses API when runModel runs then the Responses adapter is called with the Copilot key, host and headers and no access program', async () => {
    const { pipeline, calls } = recordingPipeline();
    const settings = providerRequest({ ...SESSION, provider: 'copilot', model: 'gpt-6-sol' });
    assert.equal(await pipeline.runModel(runArgs(settings)), 'report from runResponses');
    assert.equal(calls.length, 1);
    assert.deepEqual(pick(calls[0].args, [...ROUTED, 'provider']), {
      ...dispatched('copilot', { model: 'gpt-6-sol' }),
      headers: COPILOT_HEADERS,
      provider: 'copilot',
    });
  });

  it('Scenario: Given session-key settings for each provider and no override when runModel runs then exactly its own adapter is called with its own arguments', async () => {
    for (const [provider, [runner, changes]] of Object.entries(DISPATCH)) {
      const { pipeline, calls } = recordingPipeline();
      const settings = providerRequest({ ...SESSION, ...ROUTES[provider].message, provider });
      assert.equal(await pipeline.runModel(runArgs(settings)), `report from ${runner}`, provider);
      assert.equal(calls.length, 1, provider);
      assert.equal(calls[0].runner, runner, provider);
      assert.deepEqual(pick(calls[0].args, ROUTED), dispatched(provider, changes), provider);
    }
  });

  it('Scenario: Given Daybreak with no key when runModel runs then the Codex adapter is called with no key and no base URL', async () => {
    const { pipeline, calls } = recordingPipeline();
    await pipeline.runModel(runArgs(providerRequest({ provider: 'daybreak' })));
    assert.equal(calls[0].runner, 'runCodex');
    assert.deepEqual(pick(calls[0].args, ['key', 'baseUrl', 'daybreakBlue', 'model']), {
      key: null,
      baseUrl: null,
      daybreakBlue: true,
      model: 'gpt-6-sol',
    });
  });

  it('Scenario: Given settings for each provider when runModel calls the override seam then it receives the routed arguments plus provider and transport', async () => {
    for (const provider of Object.keys(DISPATCH)) {
      const seen = [];
      const settings = providerRequest({ ...SESSION, ...ROUTES[provider].message, provider });
      await runModel(
        runArgs(settings, {
          agentId: 'agent',
          purpose: 'review',
          override: async args => {
            seen.push(args);
            return 'report';
          },
        }),
      );
      assert.deepEqual(
        pick(seen[0], [...ROUTED, 'provider', 'transport', 'agentId', 'purpose']),
        {
          ...dispatched(provider, DISPATCH[provider][1]),
          provider,
          transport: undefined,
          agentId: 'agent',
          purpose: 'review',
        },
        provider,
      );
    }
    const seen = [];
    await runModel(
      runArgs(providerRequest({ provider: 'daybreak' }), {
        override: async args => seen.push(args),
      }),
    );
    assert.deepEqual(pick(seen[0], ['provider', 'transport', 'key', 'baseUrl']), {
      provider: 'daybreak',
      transport: 'codex',
      key: null,
      baseUrl: null,
    });
  });

  it('Scenario: Given settings with an unregistered provider and no override when runModel runs then it is refused and no adapter is called', async () => {
    const { pipeline, calls } = recordingPipeline();
    for (const provider of ['gitlab', 'constructor', 'toString', '', undefined]) {
      for (const transport of [undefined, 'codex']) {
        await assert.rejects(
          pipeline.runModel(
            runArgs({ provider, transport, key: 'k', model: 'm', baseUrl: 'https://x.example' }),
          ),
          refused('Unknown model provider'),
          `${provider} ${transport}`,
        );
      }
    }
    assert.deepEqual(calls, []);
  });

  it('Scenario: Given settings with an unregistered provider when runModel calls the override seam then the override still receives them', async () => {
    const seen = [];
    await runModel(
      runArgs(
        { provider: 'fixture', key: 'k', model: 'm' },
        { override: async args => seen.push(args.provider) },
      ),
    );
    assert.deepEqual(seen, ['fixture']);
  });

  it('Scenario: Given a registry protocol with no PROTOCOL_RUNNERS entry when runModel runs then it answers Unknown model provider protocol with status 500 and no adapter is called', async () => {
    // A half-made change: the responses protocol stays in the registry but loses its runner.
    const { pipeline, calls } = recordingPipeline([['    responses: runResponses,\n', '']]);
    for (const baseUrl of ['https://api.openai.com/v1', undefined])
      await assert.rejects(
        pipeline.runModel(runArgs({ provider: 'daybreak', key: 'k', model: 'm', baseUrl })),
        error =>
          error instanceof HttpError &&
          error.message === 'Unknown model provider protocol' &&
          error.status === 500,
        String(baseUrl),
      );
    assert.deepEqual(calls, []);
  });
});

/** Replaces global fetch for one test; every response comes from respond(url). */
function stubFetch(t, respond) {
  const original = global.fetch;
  const requests = [];
  global.fetch = async (url, init = {}) => {
    const request = {
      url: String(url),
      headers: new Headers(init.headers),
      body: init.body ? JSON.parse(init.body) : null,
    };
    requests.push(request);
    return respond(request.url);
  };
  t.after(() => {
    global.fetch = original;
  });
  return requests;
}
const SSE = { 'content-type': 'text/event-stream' };
const frames = events =>
  new Response(events.map(event => `data: ${JSON.stringify(event)}\n\n`).join(''), {
    status: 200,
    headers: SSE,
  });
function claudeReply() {
  const events = [
    {
      type: 'message_start',
      message: {
        id: 'msg_pin',
        type: 'message',
        role: 'assistant',
        model: 'm',
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: { input_tokens: 1, output_tokens: 0 },
      },
    },
    { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } },
    { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'report' } },
    { type: 'content_block_stop', index: 0 },
    {
      type: 'message_delta',
      delta: { stop_reason: 'end_turn', stop_sequence: null },
      usage: { output_tokens: 1 },
    },
    { type: 'message_stop' },
  ];
  const body = events
    .map(event => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`)
    .join('');
  return new Response(body, { status: 200, headers: SSE });
}
const reply = url => {
  if (url.endsWith('/messages')) return claudeReply();
  if (url.endsWith('/responses'))
    return frames([
      {
        type: 'response.completed',
        response: {
          status: 'completed',
          output: [
            {
              type: 'message',
              role: 'assistant',
              content: [{ type: 'output_text', text: 'report' }],
            },
          ],
        },
      },
    ]);
  return new Response(
    `data: ${JSON.stringify({ choices: [{ delta: { content: 'report' }, finish_reason: 'stop' }] })}\n\ndata: [DONE]\n\n`,
    { status: 200, headers: SSE },
  );
};

/** Where each HTTP provider's request goes and which credential header it carries. */
const WIRE = {
  claude: [
    'https://api.anthropic.com/v1/messages',
    { 'x-api-key': null, authorization: `Bearer ${SESSION.apiKey}` },
  ],
  bedrock: [
    `${BEDROCK_US_EAST_1}/v1/messages`,
    { 'x-api-key': SESSION.bedrockApiKey, authorization: null },
  ],
  daybreak: [
    'https://api.openai.com/v1/responses',
    { 'x-api-key': null, authorization: `Bearer ${SESSION.openaiApiKey}` },
  ],
  'daybreak-bedrock': [
    `${MANTLE}/responses`,
    { 'x-api-key': null, authorization: `Bearer ${SESSION.bedrockApiKey}` },
  ],
  openai: [
    'https://api.openai.com/v1/chat/completions',
    { 'x-api-key': null, authorization: `Bearer ${SESSION.openaiApiKey}` },
  ],
  gemini: [
    'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions',
    { 'x-api-key': null, authorization: `Bearer ${SESSION.geminiApiKey}` },
  ],
  copilot: [
    'https://api.githubcopilot.com/chat/completions',
    {
      'x-api-key': null,
      authorization: `Bearer ${SESSION.copilotToken}`,
      'copilot-integration-id': 'vscode-chat',
    },
  ],
  lmstudio: [`${LMSTUDIO}/chat/completions`, { 'x-api-key': null, authorization: null }],
};

describe('Feature: each HTTP provider reaches its own endpoint with its own credential', () => {
  it('Scenario: Given session-key settings for each HTTP provider and no override when runModel runs then one request goes to its own path with only its own credential header', async t => {
    const requests = stubFetch(t, reply);
    for (const [provider, [url, headers]] of Object.entries(WIRE)) {
      requests.length = 0;
      const settings = providerRequest({ ...SESSION, ...ROUTES[provider].message, provider });
      assert.equal(await runModel(runArgs(settings)), 'report', provider);
      assert.equal(requests.length, 1, provider);
      assert.equal(requests[0].url, url, provider);
      for (const [name, value] of Object.entries(headers))
        assert.equal(requests[0].headers.get(name), value, `${provider} ${name}`);
      const programs = requests[0].body.access_programs;
      assert.deepEqual(
        programs,
        provider === 'daybreak' ? { cyber: 'daybreak_blue' } : undefined,
        provider,
      );
    }
  });

  it('Scenario: Given settings for an HTTP provider with no base URL and no override when runModel runs then it is refused and no request is sent to a default host', async t => {
    const requests = stubFetch(t, reply);
    for (const provider of Object.keys(WIRE)) {
      for (const baseUrl of [null, undefined, '']) {
        const settings = {
          ...providerRequest({ ...SESSION, ...ROUTES[provider].message, provider }),
          baseUrl,
        };
        await assert.rejects(
          runModel(runArgs(settings)),
          error =>
            error.message === 'The model provider resolved no API address; the run was not sent' &&
            error.status === 500,
          `${provider} ${baseUrl}`,
        );
      }
    }
    assert.deepEqual(requests, []);
  });

  it('Scenario: Given settings for a CLI provider or the Daybreak Codex fallback when runModel runs then no base URL is needed', async () => {
    const { pipeline, calls } = recordingPipeline();
    for (const message of [
      { provider: 'claude-code', model: 'm' },
      { provider: 'codex' },
      { provider: 'daybreak' },
    ])
      await pipeline.runModel(runArgs(providerRequest(message)));
    assert.deepEqual(
      calls.map(call => [call.runner, call.args.baseUrl]),
      [
        ['runClaudeCode', null],
        ['runCodex', null],
        ['runCodex', null],
      ],
    );
  });
});

describe('Feature: the settings providers list and effort lookups', () => {
  it('Scenario: Given no credential anywhere when credential sources are listed then the providers come in their published order', async () => {
    const sources = await credentialSources({
      env: {},
      home: useHome(),
      run: async () => ({ stdout: '' }),
      claudeCodeStatus: async () => ({ source: null }),
      codexStatus: async () => ({ installed: false, loggedIn: false, source: null }),
    });
    assert.deepEqual(Object.keys(sources), [
      'claude',
      'bedrock',
      'foundry-claude',
      'daybreak',
      'daybreak-bedrock',
      'openai',
      'gemini',
      'grok',
      'bedrock-models',
      'foundry',
      'copilot',
      'claude-code',
      'codex',
    ]);
  });

  it('Scenario: Given no Copilot token anywhere when credential sources are listed twice then gh, Claude Code and Codex are each probed once per listing', async () => {
    const calls = { run: [], claudeCode: 0, codex: 0 };
    const options = {
      env: {},
      home: useHome(),
      run: async (command, args) => {
        calls.run.push([command, ...args]);
        return { stdout: '' };
      },
      claudeCodeStatus: async () => {
        calls.claudeCode += 1;
        return { source: 'claude auth status' };
      },
      codexStatus: async () => {
        calls.codex += 1;
        return { installed: true, loggedIn: false, source: null };
      },
    };
    const first = await credentialSources(options);
    assert.deepEqual(calls, { run: [['gh', 'auth', 'token']], claudeCode: 1, codex: 1 });
    assert.equal(first['claude-code'], 'claude auth status');
    assert.equal(first.copilot, null);
    await credentialSources(options);
    assert.equal(calls.run.length, 2);
    assert.equal(calls.claudeCode, 2);
    assert.equal(calls.codex, 2);
  });

  it('Scenario: Given the Claude Code probe throws synchronously and the Codex probe rejects later when credential sources are listed then it rejects with the Claude Code error, Codex is still probed once, and no rejection is left unhandled', async () => {
    const failure = new Error('claude executable is not readable');
    let codexCalls = 0;
    const unhandled = await unhandledRejectionsDuring(async () => {
      await assert.rejects(
        credentialSources({
          env: {},
          home: useHome(),
          run: async () => ({ stdout: '' }),
          claudeCodeStatus: () => {
            throw failure;
          },
          codexStatus: async () => {
            codexCalls += 1;
            await new Promise(resolve => setImmediate(resolve));
            throw new Error('codex login status failed');
          },
        }),
        error => error === failure,
      );
    });
    assert.equal(codexCalls, 1);
    assert.deepEqual(unhandled, []);
  });

  for (const [baseUrl, message] of [
    ['not a url', 'ANTHROPIC_BASE_URL is not a valid URL'],
    [
      'http://gateway.example',
      'ANTHROPIC_BASE_URL must be HTTPS (or loopback HTTP) without credentials',
    ],
  ]) {
    it(`Scenario: Given ANTHROPIC_BASE_URL is ${JSON.stringify(baseUrl)} when credential sources are listed then it rejects with the HttpError (500, same message), no rejection is left unhandled, and Claude Code and Codex are each probed once (they were not probed before the probes ran at the same time)`, async () => {
      const calls = { claudeCode: 0, codex: 0 };
      const unhandled = await unhandledRejectionsDuring(async () => {
        await assert.rejects(
          credentialSources({
            env: { ANTHROPIC_BASE_URL: baseUrl },
            home: useHome(),
            run: async () => ({ stdout: '' }),
            claudeCodeStatus: async () => {
              calls.claudeCode += 1;
              return { source: 'claude auth status' };
            },
            codexStatus: async () => {
              calls.codex += 1;
              return { installed: true, loggedIn: false, source: null };
            },
          }),
          error => {
            assert.ok(error instanceof HttpError);
            assert.equal(error.status, 500);
            assert.equal(error.message, message);
            return true;
          },
        );
      });
      assert.deepEqual(calls, { claudeCode: 1, codex: 1 });
      assert.deepEqual(unhandled, []);
    });
  }

  it('Scenario: Given the gh, Claude Code and Codex probes each wait for the other two when credential sources are listed then all three run at the same time and their sources are reported', async () => {
    const together = barrier(3);
    try {
      const sources = await credentialSources({
        env: {},
        home: useHome(),
        run: () => together.arrive({ stdout: '' }),
        claudeCodeStatus: () => together.arrive({ source: 'claude auth status' }),
        codexStatus: () =>
          together.arrive({ installed: true, loggedIn: true, source: 'Codex login (ChatGPT)' }),
      });
      // gh answers with no token, so the module's gh token cache stays empty for later scenarios.
      assert.equal(sources.copilot, null);
      assert.equal(sources['claude-code'], 'claude auth status');
      assert.equal(sources.codex, 'Codex login (ChatGPT)');
      assert.equal(sources.daybreak, 'Codex login (ChatGPT)');
    } finally {
      together.release();
    }
  });

  it('Scenario: Given an inherited property name as the provider when an effort is normalised then it is refused like any unknown provider', () => {
    for (const provider of ['constructor', '__proto__', 'toString', 'hasOwnProperty'])
      assert.equal(normalizeEffort(provider, 'low'), null, provider);
    assert.equal(normalizeEffort('gitlab', 'low'), null);
    assert.equal(normalizeEffort('constructor', ''), '');
  });
});

describe('Feature: the Semgrep false-positive bridge passes only its own provider key', () => {
  const CREDENTIALS = {
    instance: 'https://example.service-now.com',
    clientId: 'snow-client-id',
    clientSecret: 'snow-client-secret-fixture',
  };
  const SNOW = [
    'THREATLINT_SNOW_INSTANCE',
    'THREATLINT_SNOW_CLIENT_ID',
    'THREATLINT_SNOW_CLIENT_SECRET',
  ];
  const completed = JSON.stringify({
    type: 'finding_review_result',
    outcomes: [
      { avit: 'AVIT0042599', completed: true, kind: 'sast', disposition: 'TRUE POSITIVE' },
    ],
  });

  it('Scenario: Given every session key and a keyless provider (Claude Code or Codex) when the shared review runs then the CLI environment carries no provider key at all', async () => {
    const { reviewSemgrepAvit } = require('../lib/scan-import.cjs');
    for (const provider of ['claude-code', 'codex']) {
      const calls = [];
      await reviewSemgrepAvit('AVIT0042599', {
        body: { ...SESSION, provider },
        credentials: CREDENTIALS,
        integrations: {
          threatlintCli: async (args, options) => {
            calls.push(options.env);
            return { code: 0, stdout: completed, stderr: '' };
          },
        },
      });
      assert.deepEqual(Object.keys(calls[0]).sort(), [...SNOW].sort(), provider);
    }
  });

  it('Scenario: Given every session key and a Claude Code token when the shared review runs on Claude Code then the CLI environment carries only that token, as CLAUDE_CODE_OAUTH_TOKEN', async () => {
    const { reviewSemgrepAvit } = require('../lib/scan-import.cjs');
    const calls = [];
    await reviewSemgrepAvit('AVIT0042599', {
      body: { ...SESSION, claudeCodeToken: 'sk-ant-oat01-session', provider: 'claude-code' },
      credentials: CREDENTIALS,
      integrations: {
        threatlintCli: async (args, options) => {
          calls.push(options.env);
          return { code: 0, stdout: completed, stderr: '' };
        },
      },
    });
    assert.deepEqual(Object.keys(calls[0]).sort(), [...SNOW, 'CLAUDE_CODE_OAUTH_TOKEN'].sort());
    assert.equal(calls[0].CLAUDE_CODE_OAUTH_TOKEN, 'sk-ant-oat01-session');
  });
});
