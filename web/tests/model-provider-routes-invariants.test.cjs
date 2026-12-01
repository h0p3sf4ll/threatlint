'use strict';

/**
 * Feature: each Workbench model provider resolves its own credential, model and host.
 *
 * Characterization pins for providerRequest across all ten model providers, written before the
 * route registry replaced its per-provider maps. Every scenario runs with the credential variables
 * cleared and HOME / USERPROFILE pointed at a decoy folder, so the developer's own keys, Claude
 * settings, Codex login and model policy never take part. Copilot's "no token" case runs in a fresh
 * child process, because the GitHub CLI token cache is module state.
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { providerRequest } = require('../lib/pipeline.cjs');
const { defaultModel } = require('../lib/model-policy.cjs');

const WEB = path.resolve(__dirname, '..');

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
      refused('Choose Daybreak Blue on Bedrock for OpenAI models'),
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
