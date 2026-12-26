'use strict';

/**
 * Model lists for the settings dropdown, and provider credentials resolved from where each tool
 * normally keeps them. Resolution order: the key typed for this session, then the process
 * environment, then that tool's own configuration:
 *   Anthropic: ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN (and ANTHROPIC_BASE_URL for a gateway), then the `env` block of ~/.claude/settings.json
 *              (%USERPROFILE%\.claude\settings.json on Windows). Claude Code's subscription OAuth login
 *              (macOS Keychain / ~/.claude/.credentials.json) is never read.
 *   Gemini:    GEMINI_API_KEY, then GOOGLE_API_KEY (Google AI Studio key; OpenAI-compatible endpoint).
 *   OpenAI:    OPENAI_API_KEY, then an API key saved by the Codex CLI in ~/.codex/auth.json (API-key sign-in only).
 *   Codex:     the signed-in Codex CLI authenticates itself; Threatlint never reads its login tokens.
 *   Daybreak:  an OpenAI API key takes priority; otherwise the signed-in Codex CLI authenticates itself.
 *   Copilot:   COPILOT_GITHUB_TOKEN / GH_TOKEN / GITHUB_TOKEN, then `gh auth token` (the GitHub CLI sign-in).
 *   Bedrock:   AWS_BEARER_TOKEN_BEDROCK / BEDROCK_API_KEY, then the env block of ~/.claude/settings.json; the same
 *              key serves Claude (bedrock) and every other Bedrock model (bedrock-models, through Bedrock Mantle).
 *   Grok:      XAI_API_KEY (an xAI API key).
 *   Foundry:   AZURE_FOUNDRY_API_KEY (Claude deployments also ANTHROPIC_FOUNDRY_API_KEY) and a Foundry resource
 *              name (foundry.cjs); the model is the deployment name, typed in Settings.
 *   Claude Code: only a token typed for this session (`claude setup-token`); the CLI reads its own login.
 * Keys never leave this process except to the provider's own API; the UI only learns which source exists.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { HttpError } = require('./http.cjs');
const {
  bedrockCredential,
  daybreakBedrockCredential,
  bedrockModelsCredential,
} = require('./bedrock.cjs');
const { foundryCredential } = require('./foundry.cjs');
// The provider hosts and Copilot headers live with the route registry, so each has one copy.
const {
  MODEL_PROVIDERS,
  modelProvider,
  OPENAI_API,
  GEMINI_API,
  COPILOT_API,
  COPILOT_HEADERS,
  GROK_API,
  bedrockModelFamily,
} = require('./model-providers.cjs');

const execFileAsync = promisify(execFile);
const LIST_TIMEOUT_MS = 8000;
const ANTHROPIC_API = 'https://api.anthropic.com';
// Providers whose key is sent to an HTTP host. Claude Code also takes a session key (a `claude setup-token`
// token), but like Codex its credential source is the CLI's own sign-in, which credentialSources probes itself.
const KEYED_PROVIDERS = MODEL_PROVIDERS.filter(
  id => modelProvider(id).sessionKeyField !== null && modelProvider(id).origin !== null,
);

function claudeSettingsEnv(home = os.homedir()) {
  try {
    const env = JSON.parse(
      fs.readFileSync(path.join(home, '.claude', 'settings.json'), 'utf8'),
    ).env;
    return env && typeof env === 'object' ? env : {};
  } catch {
    return {};
  }
}

/** ANTHROPIC_BASE_URL as Claude Code sees it (environment, then settings.json); HTTPS or loopback only. */
function anthropicBaseUrl({ env = process.env, home = os.homedir() } = {}) {
  const value = env.ANTHROPIC_BASE_URL || claudeSettingsEnv(home).ANTHROPIC_BASE_URL;
  if (!value) return ANTHROPIC_API;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new HttpError('ANTHROPIC_BASE_URL is not a valid URL', 500);
  }
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !(url.protocol === 'https:' || (url.protocol === 'http:' && loopback))
  )
    throw new HttpError(
      'ANTHROPIC_BASE_URL must be HTTPS (or loopback HTTP) without credentials',
      500,
    );
  return url.toString().replace(/\/$/, '');
}

function codexAuth(home = os.homedir(), env = process.env) {
  const directory = env.CODEX_HOME ? path.resolve(env.CODEX_HOME) : path.join(home, '.codex');
  try {
    const auth = JSON.parse(fs.readFileSync(path.join(directory, 'auth.json'), 'utf8')) || {};
    // API-key sign-in can supply a project key. A ChatGPT login supplies OAuth
    // credentials for Codex itself; use the Codex provider for that account.
    return {
      auth_mode: auth.auth_mode,
      OPENAI_API_KEY:
        auth.auth_mode === 'apikey' && typeof auth.OPENAI_API_KEY === 'string'
          ? auth.OPENAI_API_KEY
          : '',
    };
  } catch {
    return {};
  }
}

async function ghToken(run = execFileAsync) {
  try {
    return (
      (
        await run('gh', ['auth', 'token'], { timeout: LIST_TIMEOUT_MS, windowsHide: true })
      ).stdout.trim() || ''
    );
  } catch {
    return '';
  }
}

const GH_SOURCE = 'GitHub CLI (gh auth token)';

// The last GitHub CLI token gh printed, kept in this process so providerRequest can stay synchronous: a run
// uses it and never starts gh. It is kept until the next Load models for Copilot (resolveKey with
// refreshCli), which reads gh again, so a gh auth switch, login, logout or refresh takes effect then; a
// failed read drops it. A session key or an environment token still takes precedence over it.
let cachedGhToken = '';
// The gh read in flight, if any: requests that arrive while it runs share its answer.
let ghRead = null;

function readGhToken(run) {
  if (!ghRead)
    ghRead = ghToken(run)
      .then(token => (cachedGhToken = token))
      .finally(() => {
        ghRead = null;
      });
  return ghRead;
}

/**
 * A Claude Code token typed for this session (`claude setup-token` prints it), or none. Only the session token is
 * read here: the CLI reads CLAUDE_CODE_OAUTH_TOKEN, and its own login, from its environment itself.
 */
function claudeCodeToken(sessionKey) {
  const token = typeof sessionKey === 'string' ? sessionKey.trim() : '';
  if (!token) return { key: '', source: null };
  if (/^sk-ant-api/.test(token))
    throw new HttpError(
      'This is an Anthropic API key. Choose the Claude provider for an API key, or paste the token `claude setup-token` prints.',
    );
  if (token.length > 4096 || /\s/.test(token))
    throw new HttpError('Paste the one token `claude setup-token` prints');
  return { key: token, source: 'session' };
}

/** Keys known without running a process: session, environment, ~/.claude/settings.json, and the cached gh token. */
function configuredKey(
  provider,
  sessionKey,
  { env = process.env, home = os.homedir(), region, resource, model } = {},
) {
  if (provider === 'claude-code') return claudeCodeToken(sessionKey);
  if (provider === 'bedrock') return bedrockCredential(sessionKey, { env, home, region });
  if (provider === 'bedrock-models')
    return bedrockModelsCredential(sessionKey, { env, home, region, model });
  if (provider === 'foundry' || provider === 'foundry-claude')
    return foundryCredential(provider, sessionKey, { env, home, resource });
  if (provider === 'daybreak-bedrock')
    return daybreakBedrockCredential(sessionKey, { env, home, region });
  if (provider === 'daybreak') provider = 'openai';
  if (typeof sessionKey === 'string' && sessionKey.trim())
    return {
      key: sessionKey.trim(),
      source: 'session',
      ...(provider === 'claude' ? { baseUrl: anthropicBaseUrl({ env, home }) } : {}),
    };
  if (provider === 'claude') {
    const baseUrl = anthropicBaseUrl({ env, home });
    const gateway = baseUrl === ANTHROPIC_API ? '' : ` via ${new URL(baseUrl).host}`;
    if (env.ANTHROPIC_API_KEY)
      return { key: env.ANTHROPIC_API_KEY, source: `ANTHROPIC_API_KEY${gateway}`, baseUrl };
    const settings = claudeSettingsEnv(home);
    for (const name of ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN']) {
      if (typeof settings[name] === 'string' && settings[name])
        return {
          key: settings[name],
          source: `~/.claude/settings.json (${name})${gateway}`,
          bearer: name === 'ANTHROPIC_AUTH_TOKEN',
          baseUrl,
        };
    }
    if (env.ANTHROPIC_AUTH_TOKEN)
      return {
        key: env.ANTHROPIC_AUTH_TOKEN,
        source: `ANTHROPIC_AUTH_TOKEN${gateway}`,
        bearer: true,
        baseUrl,
      };
  }
  if (provider === 'openai') {
    if (env.OPENAI_API_KEY) return { key: env.OPENAI_API_KEY, source: 'OPENAI_API_KEY' };
    const codex = codexAuth(home, env);
    if (typeof codex.OPENAI_API_KEY === 'string' && codex.OPENAI_API_KEY)
      return {
        key: codex.OPENAI_API_KEY,
        source: `${env.CODEX_HOME ? '$CODEX_HOME' : '~/.codex'}/auth.json (Codex API key)`,
      };
  }
  if (provider === 'gemini') {
    for (const name of ['GEMINI_API_KEY', 'GOOGLE_API_KEY'])
      if (env[name]) return { key: env[name], source: name };
  }
  if (provider === 'grok' && env.XAI_API_KEY)
    return { key: env.XAI_API_KEY, source: 'XAI_API_KEY' };
  if (provider === 'copilot') {
    for (const name of ['COPILOT_GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_TOKEN'])
      if (env[name]) return { key: env[name], source: name };
    if (cachedGhToken) return { key: cachedGhToken, source: GH_SOURCE };
  }
  return { key: '', source: null };
}

/**
 * { key, source } for a provider; key is '' when nothing is configured. refreshCli (Load models for Copilot)
 * reads gh again instead of answering from the kept token.
 */
async function resolveKey(
  provider,
  sessionKey,
  { env = process.env, home = os.homedir(), run, region, resource, refreshCli = false } = {},
) {
  const known = configuredKey(provider, sessionKey, { env, home, region, resource });
  if (provider !== 'copilot') return known;
  if (known.key && !(refreshCli && known.source === GH_SOURCE)) return known;
  const token = await readGhToken(run);
  return token ? { key: token, source: GH_SOURCE } : { key: '', source: null };
}

/** Which providers have a credential outside the session, by source label, for the settings UI. */
async function credentialSources(options = {}) {
  // The probes are independent, so they run at the same time. Each starts inside an async function,
  // so a probe that throws synchronously becomes a rejection that Promise.all handles.
  const [entries, claudeCode, codex] = await Promise.all([
    Promise.all(
      // Every provider with a session key field, in registry order; the keyless CLIs report their own login.
      KEYED_PROVIDERS.map(async provider => [
        provider,
        (await resolveKey(provider, '', options)).source,
      ]),
    ),
    (async () => (options.claudeCodeStatus || require('./claude-code.cjs').status)())(),
    (async () => (options.codexStatus || require('./codex.cjs').status)())(),
  ]);
  const sources = Object.fromEntries(entries);
  // This describes an available login, not proof of Daybreak entitlement.
  if (!sources.daybreak && codex.loggedIn) sources.daybreak = codex.source;
  return { ...sources, 'claude-code': claudeCode.source, codex: codex.source };
}

async function listJson(fetchImpl, url, headers) {
  let response;
  try {
    response = await fetchImpl(url, {
      headers: { Accept: 'application/json', ...headers },
      redirect: 'error',
      signal: AbortSignal.timeout(LIST_TIMEOUT_MS),
    });
  } catch (error) {
    throw new HttpError(`Model list request failed: ${error.cause?.message || error.message}`, 502);
  }
  if (!response.ok)
    throw new HttpError(
      `The provider refused to list models (HTTP ${response.status}). ${response.status === 401 || response.status === 403 ? 'Check the key or token.' : ''}`.trim(),
      502,
    );
  return response.json();
}

/** [{ id, name }] the credential can use. */
async function listModels(provider, credential, { fetchImpl = fetch } = {}) {
  if (provider === 'claude-code') return require('./claude-code.cjs').MODELS;
  if (provider === 'codex') return [];
  if (provider === 'daybreak' && credential.transport === 'codex')
    return [{ id: 'gpt-6-sol', name: 'GPT-6 Sol · Daybreak Blue' }];
  if (!credential.key) {
    const hints = {
      claude:
        'Set ANTHROPIC_API_KEY (or the env block of ~/.claude/settings.json), or enter a key. To use your Claude Code login instead, choose the Claude Code provider.',
      bedrock:
        'Set AWS_BEARER_TOKEN_BEDROCK or BEDROCK_API_KEY, or enter a Bedrock API key in Settings.',
      'bedrock-models':
        'Set AWS_BEARER_TOKEN_BEDROCK or BEDROCK_API_KEY, or enter a Bedrock API key in Settings.',
      grok: 'Set XAI_API_KEY to an xAI API key, or enter a key here.',
      foundry:
        'Set AZURE_FOUNDRY_API_KEY, or enter the API key of your Microsoft Foundry resource here.',
      'foundry-claude':
        'Set AZURE_FOUNDRY_API_KEY (or ANTHROPIC_FOUNDRY_API_KEY), or enter the API key of your Microsoft Foundry resource here.',
      'daybreak-bedrock':
        'Set AWS_BEARER_TOKEN_BEDROCK or BEDROCK_API_KEY, or enter a Bedrock API key with Daybreak Blue access.',
      daybreak:
        'Sign in to Codex with your Daybreak Blue account, or use an API key from an OpenAI project with Daybreak Blue enabled.',
      openai:
        codexAuth().auth_mode === 'chatgpt'
          ? 'Codex is signed in with ChatGPT. Choose the Codex provider to use that login, or set OPENAI_API_KEY for direct OpenAI API access.'
          : 'Set OPENAI_API_KEY, sign Codex in with an API key, or enter a key here.',
      gemini:
        'Set GEMINI_API_KEY (or GOOGLE_API_KEY) to a Google AI Studio API key, or enter a key here.',
      copilot:
        'Run `gh auth login` (GitHub CLI) with an account that has Copilot, set GH_TOKEN, or enter a token here.',
    };
    throw new HttpError(hints[provider] || 'No credential is configured.', 401);
  }
  // The runtime endpoint has no native model-list route. An exact model or inference profile ID is required.
  if (provider === 'bedrock') return [];
  // Foundry lists deployments only through Azure Resource Manager (an Entra sign-in), never with the resource key,
  // so the deployment name is typed in Settings.
  if (provider === 'foundry' || provider === 'foundry-claude') return [];
  if (provider === 'bedrock-models') {
    if (!credential.baseUrl)
      throw new HttpError(credential.missingAddress || 'No Bedrock region', 400);
    const data = await listJson(fetchImpl, `${credential.baseUrl}/models`, {
      Authorization: `Bearer ${credential.key}`,
    });
    // Mantle lists every model it serves; Claude runs on the bedrock provider and Daybreak Blue on its own, and
    // embedding, image and speech models cannot run a review.
    return (data.data || [])
      .map(model => model?.id)
      .filter(
        id =>
          typeof id === 'string' &&
          !/^(?:anthropic\.|openai\.gpt-daybreak)/.test(bedrockModelFamily(id)) &&
          !/(embed|rerank|image|canvas|video|speech|tts|transcribe|whisper|reel)/.test(id),
      )
      .sort()
      .map(id => ({ id, name: id }));
  }
  if (provider === 'grok') {
    const data = await listJson(fetchImpl, `${GROK_API}/models`, {
      Authorization: `Bearer ${credential.key}`,
    });
    // The list also names image and video generation models (grok-imagine-…), which cannot run a review.
    return (
      (data.data || [])
        .map(model => model?.id)
        // Multi-agent models answer only through the Responses API, not Chat Completions.
        .filter(
          id =>
            typeof id === 'string' &&
            /^grok-/.test(id) &&
            !/(imagine|image|video|multi-agent)/.test(id),
        )
        .sort()
        .reverse()
        .map(id => ({ id, name: id }))
    );
  }
  if (provider === 'daybreak-bedrock')
    return [{ id: 'openai.gpt-daybreak-blue-5.6-sol', name: 'Daybreak Blue · GPT-5.6 Sol' }];
  if (provider === 'daybreak') return [{ id: 'gpt-6-sol', name: 'GPT-6 Sol · Daybreak Blue' }];
  if (provider === 'claude') {
    const headers = {
      'anthropic-version': '2023-06-01',
      ...(credential.bearer
        ? { Authorization: `Bearer ${credential.key}` }
        : { 'x-api-key': credential.key }),
    };
    const models = [];
    let after = '';
    for (let page = 0; page < 5; page++) {
      const data = await listJson(
        fetchImpl,
        `${credential.baseUrl || ANTHROPIC_API}/v1/models?limit=100${after ? `&after_id=${encodeURIComponent(after)}` : ''}`,
        headers,
      );
      for (const model of data.data || [])
        if (typeof model.id === 'string')
          models.push({ id: model.id, name: model.display_name || model.id });
      if (!data.has_more || !data.last_id) break;
      after = data.last_id;
    }
    return models;
  }
  if (provider === 'openai') {
    const data = await listJson(fetchImpl, `${OPENAI_API}/models`, {
      Authorization: `Bearer ${credential.key}`,
    });
    // Only chat-capable families; embeddings, audio, image, and moderation models cannot run a review.
    return (data.data || [])
      .map(model => model.id)
      .filter(
        id =>
          typeof id === 'string' &&
          /^(gpt-|o\d|chatgpt-)/.test(id) &&
          !/(audio|realtime|transcribe|tts|image|search|embedding)/.test(id),
      )
      .sort()
      .map(id => ({ id, name: id }));
  }
  if (provider === 'gemini') {
    const data = await listJson(fetchImpl, `${GEMINI_API}/models`, {
      Authorization: `Bearer ${credential.key}`,
    });
    // The OpenAI-compatible list names models "models/<id>"; reviews need text chat models with tool calling.
    return (data.data || [])
      .map(model => (typeof model.id === 'string' ? model.id.replace(/^models\//, '') : ''))
      .filter(id => /^gemini-/.test(id) && !/(embedding|image|tts|live|audio|aqa|vision)/.test(id))
      .sort()
      .reverse()
      .map(id => ({ id, name: id }));
  }
  if (provider === 'copilot') {
    const data = await listJson(fetchImpl, `${COPILOT_API}/models`, {
      Authorization: `Bearer ${credential.key}`,
      ...COPILOT_HEADERS,
    });
    const models = (data.data || []).filter(model => typeof model?.id === 'string');
    for (const model of models) {
      const protocol = copilotModelProtocol(model);
      if (protocol) copilotProtocols.set(model.id, protocol);
      else copilotProtocols.delete(model.id);
    }
    // Reviews need a streamed chat model with tool calls, served through /chat/completions or (for
    // /responses-only models) /responses, that the plan does not disable.
    const usable = models.filter(
      model =>
        (model.capabilities?.type ?? 'chat') === 'chat' &&
        copilotModelProtocol(model) !== null &&
        model.capabilities?.supports?.tool_calls !== false &&
        model.policy?.state !== 'disabled',
    );
    // Paid plans mark the models they offer as picker-enabled. Copilot Free marks every model
    // picker-disabled, so there the choice is the chat-picker models (those with a picker category)
    // that its policy enables.
    const picker = usable.filter(model => model.model_picker_enabled !== false);
    return (
      picker.length
        ? picker
        : usable.filter(model => model.policy?.state === 'enabled' && model.model_picker_category)
    ).map(model => ({ id: model.id, name: model.name || model.id }));
  }
  throw new HttpError('Unknown model provider');
}

// The adapter protocol Copilot serves each model it has listed through, by model id: 'chat-completions', or
// 'responses' for a model it serves only through its Responses API. Every Copilot model list refreshes it.
const copilotProtocols = new Map();

/** 'chat-completions' when Copilot serves the model there (or names no endpoints), 'responses' when only there, else null. */
function copilotModelProtocol(model) {
  const endpoints = model.supported_endpoints;
  if (!Array.isArray(endpoints) || endpoints.includes('/chat/completions'))
    return 'chat-completions';
  return endpoints.includes('/responses') ? 'responses' : null;
}

/**
 * The protocol a Copilot run uses for a model: 'responses' for a model Copilot serves only through its Responses
 * API, otherwise 'chat-completions'. It answers from the last Copilot model list; for a model that list has not
 * named (after a restart, or a headless run that never pressed Load models) it lists Copilot's models once with the
 * run's key. A failed list leaves Chat Completions, whose own request then reports the failure.
 */
async function copilotProtocol(model, key, { fetchImpl = fetch } = {}) {
  if (!copilotProtocols.has(model) && key) {
    try {
      await listModels('copilot', { key }, { fetchImpl });
    } catch {
      // The run's request reports a refused or unreachable Copilot with its own message.
    }
  }
  return copilotProtocols.get(model) || 'chat-completions';
}

module.exports = {
  ANTHROPIC_API,
  GEMINI_API,
  anthropicBaseUrl,
  resolveKey,
  configuredKey,
  credentialSources,
  listModels,
  copilotProtocol,
  claudeSettingsEnv,
  COPILOT_API,
  COPILOT_HEADERS,
};
