'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  resolveKey,
  configuredKey,
  listModels,
  copilotProtocol,
  COPILOT_HEADERS,
} = require('../lib/model-catalog.cjs');
const { registerWorkspaceRoutes } = require('../lib/routes/workspace.cjs');
const { registerProviderTools } = require('../lib/mcp-provider-tools.cjs');
const { z } = require('zod');
const { providerRequest } = require('../lib/pipeline.cjs');
const { openAiTurn } = require('../lib/providers.cjs');
const guard = require('./helpers/no-child-process.cjs');

const json = body => ({ ok: true, status: 200, json: async () => body });
function home(settings) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));
  if (settings) {
    fs.mkdirSync(path.join(dir, '.claude'));
    fs.writeFileSync(path.join(dir, '.claude/settings.json'), JSON.stringify({ env: settings }));
  }
  return dir;
}

describe('Provider credentials from where each tool keeps them', () => {
  it('prefers the session key, then the environment, then ~/.claude/settings.json', async () => {
    const dir = home({ ANTHROPIC_API_KEY: 'from-settings' });
    assert.deepEqual(
      await resolveKey('claude', ' typed ', { env: { ANTHROPIC_API_KEY: 'env' }, home: dir }),
      { key: 'typed', source: 'session', baseUrl: 'https://api.anthropic.com' },
    );
    assert.equal(
      (await resolveKey('claude', '', { env: { ANTHROPIC_API_KEY: 'env' }, home: dir })).source,
      'ANTHROPIC_API_KEY',
    );
    assert.deepEqual(await resolveKey('claude', '', { env: {}, home: dir }), {
      key: 'from-settings',
      source: '~/.claude/settings.json (ANTHROPIC_API_KEY)',
      bearer: false,
      baseUrl: 'https://api.anthropic.com',
    });
    assert.equal(
      (await resolveKey('claude', '', { env: {}, home: home({ ANTHROPIC_AUTH_TOKEN: 't' }) }))
        .bearer,
      true,
    );
    assert.deepEqual(await resolveKey('claude', '', { env: {}, home: home() }), {
      key: '',
      source: null,
    });
  });
  it('follows ANTHROPIC_BASE_URL to a gateway, from the environment or settings.json', async () => {
    const gateway = await resolveKey('claude', '', {
      env: {},
      home: home({
        ANTHROPIC_API_KEY: 'k',
        ANTHROPIC_BASE_URL: 'https://llm-gateway.example.com/',
      }),
    });
    assert.deepEqual(
      [gateway.baseUrl, gateway.source],
      [
        'https://llm-gateway.example.com',
        '~/.claude/settings.json (ANTHROPIC_API_KEY) via llm-gateway.example.com',
      ],
    );
    let url;
    await listModels('claude', gateway, {
      fetchImpl: async target => {
        url = target;
        return json({ data: [] });
      },
    });
    assert.match(url, /^https:\/\/llm-gateway\.example\.com\/v1\/models/);
    await assert.rejects(
      resolveKey('claude', '', {
        env: { ANTHROPIC_API_KEY: 'k', ANTHROPIC_BASE_URL: 'http://attacker.example' },
        home: home(),
      }),
      /HTTPS/,
    );
  });
  it('uses GitHub tokens from the environment, then the GitHub CLI sign-in, for Copilot', async () => {
    assert.equal(
      (await resolveKey('copilot', '', { env: { GH_TOKEN: 'gh-env' }, home: home() })).source,
      'GH_TOKEN',
    );
    const run = async (file, args) => {
      assert.deepEqual([file, args], ['gh', ['auth', 'token']]);
      return { stdout: 'gho_cli\n' };
    };
    assert.deepEqual(await resolveKey('copilot', '', { env: {}, home: home(), run }), {
      key: 'gho_cli',
      source: 'GitHub CLI (gh auth token)',
    });
    assert.equal(
      configuredKey('copilot', '', { env: {}, home: home() }).key,
      'gho_cli',
      'the CLI token is cached for runs',
    );
  });
});

/** A copy of the catalog with its own GitHub CLI token cache; the shared copy stays cached. */
function freshCatalog() {
  const file = require.resolve('../lib/model-catalog.cjs');
  const kept = require.cache[file];
  delete require.cache[file];
  try {
    return require(file);
  } finally {
    require.cache[file] = kept;
  }
}

describe('Feature: the GitHub CLI token for Copilot is kept until the next Load models', () => {
  it('Scenario: Given gh printed one token and now prints another when the Copilot key is resolved again without a refresh (as the settings sources and runs do) then the first token is still used and gh is not run again', async () => {
    const catalog = freshCatalog();
    const printed = ['gho_first', 'gho_second'];
    const runs = [];
    const run = async (file, args) => {
      runs.push([file, ...args]);
      return { stdout: printed[runs.length - 1] + '\n' };
    };
    const options = { env: {}, home: home(), run };
    const first = { key: 'gho_first', source: 'GitHub CLI (gh auth token)' };
    assert.deepEqual(await catalog.resolveKey('copilot', '', options), first);
    assert.deepEqual(await catalog.resolveKey('copilot', '', options), first);
    assert.deepEqual(catalog.configuredKey('copilot', '', options), first);
    assert.deepEqual(runs, [['gh', 'auth', 'token']]);
  });

  it('Scenario: Given gh printed one token and now prints another when the Copilot key is resolved with refreshCli (Load models) then gh is run again and the new token is used and kept', async () => {
    const catalog = freshCatalog();
    const printed = ['made-up-token-first', 'made-up-token-second'];
    const runs = [];
    const run = async (file, args) => {
      runs.push([file, ...args]);
      return { stdout: printed[runs.length - 1] + '\n' };
    };
    const options = { env: {}, home: home(), run };
    const second = { key: 'made-up-token-second', source: 'GitHub CLI (gh auth token)' };
    await catalog.resolveKey('copilot', '', options);
    assert.deepEqual(
      await catalog.resolveKey('copilot', '', { ...options, refreshCli: true }),
      second,
    );
    assert.deepEqual(catalog.configuredKey('copilot', '', options), second);
    assert.equal(runs.length, 2);
  });

  it('Scenario: Given gh printed a token earlier when GH_TOKEN is set and the Copilot key is resolved then the environment token is used and gh is not run again', async () => {
    const catalog = freshCatalog();
    const runs = [];
    const run = async (file, args) => {
      runs.push([file, ...args]);
      return { stdout: 'gho_cli\n' };
    };
    await catalog.resolveKey('copilot', '', { env: {}, home: home(), run });
    assert.deepEqual(
      await catalog.resolveKey('copilot', '', { env: { GH_TOKEN: 'gh-env' }, home: home(), run }),
      { key: 'gh-env', source: 'GH_TOKEN' },
    );
    assert.equal(runs.length, 1);
  });

  it('Scenario: Given gh printed nothing when the Copilot key is resolved twice then gh is run each time and no key is found', async () => {
    const catalog = freshCatalog();
    const runs = [];
    const run = async (file, args) => {
      runs.push([file, ...args]);
      return { stdout: '' };
    };
    const options = { env: {}, home: home(), run };
    const none = { key: '', source: null };
    assert.deepEqual(await catalog.resolveKey('copilot', '', options), none);
    assert.deepEqual(await catalog.resolveKey('copilot', '', options), none);
    assert.equal(runs.length, 2);
  });
});

/** A made-up gh: each `gh auth token` answers the next entry (a token, '' for none, or an Error to throw). */
function standInGh(printed) {
  const runs = [];
  const run = async (file, args) => {
    runs.push([file, ...args]);
    const answer = printed[Math.min(runs.length, printed.length) - 1];
    if (answer instanceof Error) throw answer;
    return { stdout: answer ? `${answer}\n` : '' };
  };
  return { runs, run };
}

/**
 * The integrations the model listing gets: the catalog copy's resolveKey with a stand-in gh and a faked
 * fetch that records the Authorization header it was sent.
 */
function copilotIntegrations(catalog, gh, { env = {}, sent = [], answer } = {}) {
  return {
    resolveKey: (provider, sessionKey, options) =>
      catalog.resolveKey(provider, sessionKey, { ...options, env, home: home(), run: gh.run }),
    fetchImpl: async (_url, options) => {
      sent.push(options.headers.Authorization);
      return answer || json({ data: [{ id: 'made-up-model', name: 'Made-up model' }] });
    },
  };
}

/**
 * Load models for Copilot through the registered POST /api/models handler. It resolves to the response
 * body, or rejects with an error that carries the response status, its error text and the body.
 */
async function loadModels(catalog, gh, { key, ...rest } = {}) {
  const routes = new Map();
  const app = {
    get() {},
    delete() {},
    post(route, handler) {
      routes.set(route, handler);
    },
  };
  registerWorkspaceRoutes(app, {
    store: { sessions: new Map() },
    reports: {},
    integrations: copilotIntegrations(catalog, gh, rest),
  });
  let status;
  let body;
  await routes.get('/api/models')(
    { body: { provider: 'copilot', ...(key === undefined ? {} : { key }) } },
    {
      headersSent: false,
      status(code) {
        status = code;
        return this;
      },
      json(payload) {
        body = payload;
      },
    },
  );
  if (status === 200) return body;
  throw Object.assign(new Error(body.error), { status, body });
}

const GH_HINT =
  'Run `gh auth login` (GitHub CLI) with an account that has Copilot, set GH_TOKEN, or enter a token here.';
const MODELS = [{ id: 'made-up-model', name: 'Made-up model' }];

/** Runs fn with the Copilot token variables removed from process.env, as a run reads process.env. */
function withoutTokenEnv(fn) {
  const names = ['COPILOT_GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN'];
  const saved = names.map(name => [name, process.env[name]]);
  for (const name of names) delete process.env[name];
  try {
    return fn();
  } finally {
    for (const [name, value] of saved) if (value !== undefined) process.env[name] = value;
  }
}

describe('Feature: Load models for Copilot with the GitHub CLI sign-in', () => {
  it('Scenario: Given gh printed one token and now prints another (the active account changed) when Copilot models are loaded again then gh is run again, the new token is sent and the new token is kept', async () => {
    const catalog = freshCatalog();
    const gh = standInGh(['made-up-token-one', 'made-up-token-two']);
    const sent = [];
    const loaded = { source: 'GitHub CLI (gh auth token)', models: MODELS };
    assert.deepEqual(await loadModels(catalog, gh, { sent }), loaded);
    assert.deepEqual(await loadModels(catalog, gh, { sent }), loaded);
    assert.deepEqual(sent, ['Bearer made-up-token-one', 'Bearer made-up-token-two']);
    assert.deepEqual(gh.runs, [
      ['gh', 'auth', 'token'],
      ['gh', 'auth', 'token'],
    ]);
    assert.deepEqual(catalog.configuredKey('copilot', '', { env: {} }), {
      key: 'made-up-token-two',
      source: 'GitHub CLI (gh auth token)',
    });
  });

  it('Scenario: Given two Copilot model loads arrive at the same moment when gh answers then gh starts once and both send its token', async () => {
    const catalog = freshCatalog();
    let answer;
    const runs = [];
    const gh = {
      runs,
      run: (file, args) => {
        runs.push([file, ...args]);
        return new Promise(resolve => {
          answer = resolve;
        });
      },
    };
    const sent = [];
    const both = Promise.all([
      loadModels(catalog, gh, { sent }),
      loadModels(catalog, gh, { sent }),
    ]);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(runs.length, 1);
    answer({ stdout: 'made-up-token-shared\n' });
    const loaded = { source: 'GitHub CLI (gh auth token)', models: MODELS };
    assert.deepEqual(await both, [loaded, loaded]);
    assert.deepEqual(sent, ['Bearer made-up-token-shared', 'Bearer made-up-token-shared']);
    assert.equal(runs.length, 1);
    // The read is over, so the next Load models starts gh again.
    await loadModels(catalog, standInGh(['made-up-token-later']), { sent });
    assert.equal(sent.at(-1), 'Bearer made-up-token-later');
  });

  for (const [what, answer] of [
    ['now prints no token', ''],
    ['is now not found', Object.assign(new Error('spawn gh ENOENT'), { code: 'ENOENT' })],
  ]) {
    it(`Scenario: Given gh printed a token earlier and ${what} when Copilot models are loaded then it answers 401 with the GitHub CLI hint, asks the provider nothing and drops the kept token`, async () => {
      const catalog = freshCatalog();
      const gh = standInGh(['made-up-token-one', answer]);
      const sent = [];
      await loadModels(catalog, gh, { sent });
      await assert.rejects(loadModels(catalog, gh, { sent }), error => {
        assert.equal(error.status, 401);
        assert.equal(error.message, GH_HINT);
        assert.doesNotMatch(
          `${error.message} ${error.stack} ${JSON.stringify(error.body)}`,
          /made-up-token/,
        );
        return true;
      });
      assert.deepEqual(sent, ['Bearer made-up-token-one']);
      assert.equal(gh.runs.length, 2);
      assert.deepEqual(catalog.configuredKey('copilot', '', { env: {} }), {
        key: '',
        source: null,
      });
    });
  }

  for (const [what, answer] of [
    ['gh prints no token', ''],
    ['gh is not found', Object.assign(new Error('spawn gh ENOENT'), { code: 'ENOENT' })],
  ]) {
    it(`Scenario: Given ${what} when Copilot models are loaded then it answers 401 with the GitHub CLI hint and asks the provider nothing`, async () => {
      const catalog = freshCatalog();
      const gh = standInGh([answer]);
      const sent = [];
      await assert.rejects(loadModels(catalog, gh, { sent }), error => {
        assert.equal(error.status, 401);
        assert.equal(error.message, GH_HINT);
        return true;
      });
      assert.deepEqual(sent, []);
      assert.equal(gh.runs.length, 1);
      assert.equal(catalog.configuredKey('copilot', '', { env: {} }).key, '');
    });
  }

  it('Scenario: Given gh printed a token earlier when Copilot models are loaded with a session key or an environment token then that key is sent and gh is not run again', async () => {
    const catalog = freshCatalog();
    const gh = standInGh(['made-up-token-one', 'made-up-token-two']);
    const sent = [];
    await loadModels(catalog, gh, { sent });
    assert.deepEqual(await loadModels(catalog, gh, { sent, key: ' made-up-session-key ' }), {
      source: 'session',
      models: MODELS,
    });
    assert.deepEqual(
      await loadModels(catalog, gh, { sent, env: { GH_TOKEN: 'made-up-env-token' } }),
      { source: 'GH_TOKEN', models: MODELS },
    );
    assert.deepEqual(sent, [
      'Bearer made-up-token-one',
      'Bearer made-up-session-key',
      'Bearer made-up-env-token',
    ]);
    assert.equal(gh.runs.length, 1);
  });

  it('Scenario: Given the provider refuses the gh token when Copilot models are loaded then the error names the HTTP status and never the token', async () => {
    const catalog = freshCatalog();
    const gh = standInGh(['made-up-token-one']);
    await assert.rejects(
      loadModels(catalog, gh, { answer: { ok: false, status: 401, json: async () => ({}) } }),
      error => {
        assert.equal(error.status, 502);
        assert.equal(
          error.message,
          'The provider refused to list models (HTTP 401). Check the key or token.',
        );
        assert.doesNotMatch(
          `${error.message} ${error.stack} ${JSON.stringify(error.body)}`,
          /made-up-token/,
        );
        return true;
      },
    );
  });

  it('Scenario: Given gh printed a token when a Copilot run is set up then the run uses the kept token and starts no process', async () => {
    const gh = standInGh(['made-up-run-token']);
    // The run reads the catalog the pipeline loaded, so this resolves through that shared copy.
    const kept = await resolveKey('copilot', '', { env: {}, home: home(), run: gh.run });
    assert.ok(kept.key);
    const started = guard.calls.length;
    const settings = withoutTokenEnv(() =>
      providerRequest({ provider: 'copilot', model: 'made-up-model' }),
    );
    assert.equal(settings.key, kept.key);
    assert.equal(guard.calls.length, started);
    assert.ok(gh.runs.length <= 1);
  });

  it('Scenario: Given the gh account changed and Copilot models were loaded again when a Copilot run is set up then the run uses the new token and starts no process', async () => {
    // The run reads the catalog the pipeline loaded, so the loads go through that shared copy.
    const shared = require('../lib/model-catalog.cjs');
    const gh = standInGh(['made-up-token-old', 'made-up-token-new']);
    await loadModels(shared, gh);
    await loadModels(shared, gh);
    assert.equal(gh.runs.length, 2);
    const started = guard.calls.length;
    const settings = withoutTokenEnv(() =>
      providerRequest({ provider: 'copilot', model: 'made-up-model' }),
    );
    assert.equal(settings.key, 'made-up-token-new');
    assert.equal(guard.calls.length, started);
    assert.equal(gh.runs.length, 2);
  });
});

/** The action the MCP list_models tool runs, registered with the given integrations. */
function mcpListModels(integrations) {
  const actions = new Map();
  registerProviderTools({
    z,
    integrations,
    tool: (name, _description, _schema, action) => actions.set(name, action),
  });
  return actions.get('list_models');
}

describe('Feature: the MCP list_models tool and the kept GitHub CLI token', () => {
  it('Scenario: Given no GitHub CLI token is kept when the MCP list_models tool lists Copilot models then gh is run once and its token is sent and kept', async () => {
    const catalog = freshCatalog();
    const gh = standInGh(['made-up-token-one']);
    const sent = [];
    const listCopilot = mcpListModels(copilotIntegrations(catalog, gh, { sent }));
    assert.deepEqual(await listCopilot({ provider: 'copilot' }), {
      source: 'GitHub CLI (gh auth token)',
      models: MODELS,
    });
    assert.deepEqual(sent, ['Bearer made-up-token-one']);
    assert.deepEqual(gh.runs, [['gh', 'auth', 'token']]);
    assert.equal(catalog.configuredKey('copilot', '', { env: {} }).key, 'made-up-token-one');
  });

  it('Scenario: Given gh printed one token and now prints another when the MCP list_models tool lists Copilot models again, even with a refreshCli field in its input, then the kept token is sent and gh is not run again', async () => {
    const catalog = freshCatalog();
    const gh = standInGh(['made-up-token-one', 'made-up-token-two']);
    const sent = [];
    const listCopilot = mcpListModels(copilotIntegrations(catalog, gh, { sent }));
    const loaded = { source: 'GitHub CLI (gh auth token)', models: MODELS };
    assert.deepEqual(await listCopilot({ provider: 'copilot' }), loaded);
    assert.deepEqual(await listCopilot({ provider: 'copilot' }), loaded);
    assert.deepEqual(await listCopilot({ provider: 'copilot', refreshCli: true }), loaded);
    assert.deepEqual(sent, [
      'Bearer made-up-token-one',
      'Bearer made-up-token-one',
      'Bearer made-up-token-one',
    ]);
    assert.equal(gh.runs.length, 1);
    assert.equal(catalog.configuredKey('copilot', '', { env: {} }).key, 'made-up-token-one');
  });

  it('Scenario: Given the MCP list_models tool kept a gh token when Load models for Copilot (POST /api/models) runs after the account changed then gh is run again and the new token is sent and kept', async () => {
    const catalog = freshCatalog();
    const gh = standInGh(['made-up-token-one', 'made-up-token-two']);
    const sent = [];
    await mcpListModels(copilotIntegrations(catalog, gh, { sent }))({ provider: 'copilot' });
    assert.deepEqual(await loadModels(catalog, gh, { sent }), {
      source: 'GitHub CLI (gh auth token)',
      models: MODELS,
    });
    assert.deepEqual(sent, ['Bearer made-up-token-one', 'Bearer made-up-token-two']);
    assert.equal(gh.runs.length, 2);
    assert.equal(catalog.configuredKey('copilot', '', { env: {} }).key, 'made-up-token-two');
  });
});

describe('Model lists for the settings dropdown', () => {
  it('pages Claude models with an API key', async () => {
    const calls = [];
    const fetchImpl = async (url, options) => {
      calls.push({ url, options });
      return json(
        url.includes('after_id')
          ? { data: [{ id: 'claude-haiku-5-5' }], has_more: false }
          : {
              data: [{ id: 'claude-opus-5-5', display_name: 'Claude Opus 5.5' }],
              has_more: true,
              last_id: 'claude-opus-5-5',
            },
      );
    };
    assert.deepEqual(await listModels('claude', { key: 'k' }, { fetchImpl }), [
      { id: 'claude-opus-5-5', name: 'Claude Opus 5.5' },
      { id: 'claude-haiku-5-5', name: 'claude-haiku-5-5' },
    ]);
    assert.equal(calls[0].options.headers['x-api-key'], 'k');
    assert.equal(calls[0].options.redirect, 'error');
  });
  it('keeps only chat models for OpenAI', async () => {
    const fetchImpl = async () =>
      json({
        data: [
          'gpt-5',
          'text-embedding-3-large',
          'gpt-4o-realtime-preview',
          'o3',
          'dall-e-3',
          'whisper-1',
        ].map(id => ({ id })),
      });
    assert.deepEqual(
      (await listModels('openai', { key: 'k' }, { fetchImpl })).map(model => model.id),
      ['gpt-5', 'o3'],
    );
  });
  it('lists Copilot chat models with tool calling that the plan enables, Responses-only ones included', async () => {
    let seen;
    const fetchImpl = async (url, options) => {
      seen = { url, options };
      return json({
        data: [
          {
            id: 'claude-sonnet-4.5',
            name: 'Claude Sonnet 4.5',
            model_picker_enabled: true,
            capabilities: { type: 'chat', supports: { tool_calls: true } },
          },
          { id: 'text-embedding-3-small', capabilities: { type: 'embeddings' } },
          { id: 'gpt-old', model_picker_enabled: false, capabilities: { type: 'chat' } },
          { id: 'o1-preview', capabilities: { type: 'chat', supports: { tool_calls: false } } },
          { id: 'gpt-5', policy: { state: 'disabled' }, capabilities: { type: 'chat' } },
          {
            id: 'gpt-6-sol',
            model_picker_enabled: true,
            supported_endpoints: ['/responses'],
            capabilities: { type: 'chat', supports: { tool_calls: true } },
          },
        ],
      });
    };
    assert.deepEqual(await listModels('copilot', { key: 'gho' }, { fetchImpl }), [
      { id: 'claude-sonnet-4.5', name: 'Claude Sonnet 4.5' },
      { id: 'gpt-6-sol', name: 'gpt-6-sol' },
    ]);
    assert.equal(seen.url, 'https://api.githubcopilot.com/models');
    assert.equal(seen.options.headers.Authorization, 'Bearer gho');
    assert.equal(
      seen.options.headers['Copilot-Integration-Id'],
      COPILOT_HEADERS['Copilot-Integration-Id'],
    );
  });
  it('lists the policy-enabled picker models on Copilot Free, which marks every model picker-disabled', async () => {
    const chat = { type: 'chat', supports: { tool_calls: true } };
    const fetchImpl = async () =>
      json({
        data: [
          {
            id: 'gpt-4.1',
            name: 'GPT-4.1',
            model_picker_enabled: false,
            model_picker_category: 'versatile',
            policy: { state: 'enabled' },
            capabilities: chat,
          },
          {
            id: 'gpt-4.1-2025-04-14',
            model_picker_enabled: false,
            policy: { state: 'enabled' },
            capabilities: chat,
          },
          {
            id: 'claude-opus-5.5',
            model_picker_enabled: false,
            model_picker_category: 'powerful',
            policy: { state: 'disabled' },
            capabilities: chat,
          },
          { id: 'gpt-4o-mini', model_picker_enabled: false, capabilities: chat },
          {
            id: 'gpt-6-luna',
            model_picker_enabled: false,
            model_picker_category: 'versatile',
            policy: { state: 'enabled' },
            supported_endpoints: ['/responses'],
            capabilities: chat,
          },
        ],
      });
    assert.deepEqual(await listModels('copilot', { key: 'gho' }, { fetchImpl }), [
      { id: 'gpt-4.1', name: 'GPT-4.1' },
      { id: 'gpt-6-luna', name: 'gpt-6-luna' },
    ]);
  });
  it('remembers how Copilot serves each listed model, and lists them once for a model it has not seen', async () => {
    const chat = { type: 'chat', supports: { tool_calls: true } };
    const requests = [];
    const fetchImpl = async (url, options) => {
      requests.push({ url, authorization: options.headers.Authorization });
      return json({
        data: [
          { id: 'proto-chat', supported_endpoints: ['/chat/completions'], capabilities: chat },
          {
            id: 'proto-both',
            supported_endpoints: ['/chat/completions', '/responses'],
            capabilities: chat,
          },
          { id: 'proto-responses', supported_endpoints: ['/responses'], capabilities: chat },
          { id: 'proto-legacy', capabilities: chat },
          { id: 'proto-decisions', supported_endpoints: ['/v1/decisions'], capabilities: chat },
        ],
      });
    };
    assert.equal(await copilotProtocol('proto-responses', 'gho_run', { fetchImpl }), 'responses');
    assert.deepEqual(requests, [
      { url: 'https://api.githubcopilot.com/models', authorization: 'Bearer gho_run' },
    ]);
    for (const [model, protocol] of [
      ['proto-chat', 'chat-completions'],
      ['proto-both', 'chat-completions'],
      ['proto-legacy', 'chat-completions'],
      ['proto-responses', 'responses'],
    ])
      assert.equal(await copilotProtocol(model, 'gho_run', { fetchImpl }), protocol, model);
    assert.equal(requests.length, 1, 'listed models are answered without another request');
    assert.equal(
      await copilotProtocol('proto-decisions', 'gho_run', { fetchImpl }),
      'chat-completions',
    );
    assert.equal(
      requests.length,
      2,
      'a model Copilot serves on neither endpoint is looked up again',
    );
  });
  it('leaves Chat Completions when Copilot cannot list its models, or there is no key to ask with', async () => {
    let asked = 0;
    const refused = async () => {
      asked++;
      return { ok: false, status: 401, json: async () => ({}) };
    };
    assert.equal(
      await copilotProtocol('proto-unlisted', 'gho', { fetchImpl: refused }),
      'chat-completions',
    );
    assert.equal(asked, 1);
    assert.equal(
      await copilotProtocol('proto-unlisted', '', { fetchImpl: refused }),
      'chat-completions',
    );
    assert.equal(asked, 1, 'no key, no request');
  });
  it('explains a missing credential', async () => {
    await assert.rejects(listModels('copilot', { key: '' }), /gh auth login/);
    const dir = home();
    fs.mkdirSync(path.join(dir, '.codex'));
    fs.writeFileSync(
      path.join(dir, '.codex/auth.json'),
      JSON.stringify({ auth_mode: 'apikey', OPENAI_API_KEY: 'sk-codex' }),
    );
    assert.deepEqual(await resolveKey('openai', '', { env: {}, home: dir }), {
      key: 'sk-codex',
      source: '~/.codex/auth.json (Codex API key)',
    });
    fs.writeFileSync(
      path.join(dir, '.codex/auth.json'),
      JSON.stringify({
        auth_mode: 'chatgpt',
        OPENAI_API_KEY: null,
        tokens: { access_token: 'subscription' },
      }),
    );
    assert.equal(
      (await resolveKey('openai', '', { env: {}, home: dir })).key,
      '',
      'ChatGPT-account Codex tokens are never used',
    );
    const codexHome = path.join(dir, 'custom-codex');
    fs.mkdirSync(codexHome);
    fs.writeFileSync(
      path.join(codexHome, 'auth.json'),
      JSON.stringify({ auth_mode: 'apikey', OPENAI_API_KEY: 'custom-api-key' }),
    );
    assert.deepEqual(
      await resolveKey('openai', '', { env: { CODEX_HOME: codexHome }, home: dir }),
      { key: 'custom-api-key', source: '$CODEX_HOME/auth.json (Codex API key)' },
    );
    fs.writeFileSync(
      path.join(codexHome, 'auth.json'),
      JSON.stringify({ auth_mode: 'chatgpt', tokens: { access_token: 'subscription' } }),
    );
    assert.equal(
      (await resolveKey('openai', '', { env: { CODEX_HOME: codexHome }, home: dir })).key,
      '',
    );
  });
});

describe('Copilot as a review provider', () => {
  it('runs through the OpenAI-compatible path with Copilot headers', async () => {
    const settings = providerRequest({
      provider: 'copilot',
      model: 'claude-sonnet-4.5',
      copilotToken: 'gho_session',
    });
    assert.deepEqual(
      { baseUrl: settings.baseUrl, key: settings.key },
      { baseUrl: 'https://api.githubcopilot.com', key: 'gho_session' },
    );
    const original = global.fetch;
    let sent;
    global.fetch = async (url, options) => {
      sent = { url, options };
      return {
        ok: true,
        body: (async function* () {
          yield new TextEncoder().encode(
            'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n',
          );
        })(),
      };
    };
    try {
      await openAiTurn({ ...settings, messages: [], onEvent: () => {} });
    } finally {
      global.fetch = original;
    }
    assert.equal(sent.url, 'https://api.githubcopilot.com/chat/completions');
    assert.equal(sent.options.headers.Authorization, 'Bearer gho_session');
    assert.equal(sent.options.headers['Copilot-Integration-Id'], 'vscode-chat');
  });
});
