'use strict';

/**
 * The Workbench model provider registry: one frozen route descriptor per provider, in Workbench order.
 *
 * A descriptor is data only, and holds just the fields every provider has:
 *   id               the provider id clients send
 *   protocol         which adapter runs it (see PROTOCOLS; pipeline.cjs maps each to one runner, with no default).
 *                    The Python registry calls this selector protocol too; on this side settings.transport means
 *                    only the Daybreak Codex fallback (model-route.cjs)
 *   sessionKeyField  the one request field its session key is read from, or null for a provider that
 *                    authenticates itself (no key passes through Threatlint). Two keyed providers fall back to a
 *                    CLI login when no key is given (model-route.cjs): daybreak to Codex, and claude-code, whose
 *                    key is a Claude Code token from `claude setup-token` (the web version has no terminal to
 *                    sign the CLI in, so a token is its only way in)
 *   origin           where its requests go: a fixed https base URL, which may carry a path (OPENAI_API ends in
 *                    /v1), so it is not a URL origin in the strict sense; 'credential' (the credential resolver
 *                    names the host: Anthropic or its gateway, the Bedrock region, the Mantle endpoint, the
 *                    Microsoft Foundry resource),
 *                    'lmstudio' (the validated LM Studio URL), or null for a CLI that reaches its own host
 *   efforts          the reasoning effort levels it accepts
 *   missingKey       the message shown when it has no credential, or null when it is keyless
 *   headers          extra request headers, or null
 * Per-provider model rules (defaults, locks, refusals) are one optional pure function beside the descriptor in
 * MODEL_RULES. A descriptor never holds a runner, an SDK or a credential, never reads the environment and never
 * defaults anything for another provider. The registry is a leaf: it requires only http.cjs, so loading it pulls in
 * no SDK. Nothing here reads src/threatlint/data/integrations.json; the drift tests compare the two.
 */
const { HttpError } = require('./http.cjs');

const OPENAI_API = 'https://api.openai.com/v1';
const GEMINI_API = 'https://generativelanguage.googleapis.com/v1beta/openai';
const COPILOT_API = 'https://api.githubcopilot.com';
// xAI's API host: its docs moved from docs.x.ai to docs.grok.com, and every example names api.grok.com.
const GROK_API = 'https://api.grok.com/v1';
// Copilot requires an editor identity on every request.
const COPILOT_HEADERS = Object.freeze({
  'Copilot-Integration-Id': 'vscode-chat',
  'Editor-Version': 'Threatlint/1.0',
});

const PROTOCOLS = Object.freeze([
  'messages',
  'chat-completions',
  'responses',
  'claude-code',
  'codex',
]);
/** Protocols whose adapter sends HTTP requests itself, and so needs a resolved base URL. */
const HTTP_PROTOCOLS = Object.freeze(['messages', 'chat-completions', 'responses']);

const CLAUDE_EFFORTS = Object.freeze(['low', 'medium', 'high', 'xhigh', 'max']);
const OPENAI_EFFORTS = Object.freeze(['low', 'medium', 'high', 'xhigh']);
const BASIC_EFFORTS = Object.freeze(['low', 'medium', 'high']);

const ADD_KEY = 'Add a provider API key in Settings or configure the server environment';
const COPILOT_SIGN_IN =
  'Sign in with the GitHub CLI (gh auth login) or enter a GitHub token with Copilot access in Settings';
const CLAUDE_CODE_SIGN_IN =
  'Sign Claude Code in, or paste the token `claude setup-token` prints into Settings';

const route = fields => Object.freeze(fields);
const ROUTES = Object.freeze(
  Object.assign(Object.create(null), {
    claude: route({
      id: 'claude',
      protocol: 'messages',
      sessionKeyField: 'apiKey',
      origin: 'credential',
      efforts: CLAUDE_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    'claude-code': route({
      id: 'claude-code',
      protocol: 'claude-code',
      sessionKeyField: 'claudeCodeToken',
      origin: null,
      efforts: CLAUDE_EFFORTS,
      missingKey: CLAUDE_CODE_SIGN_IN,
      headers: null,
    }),
    bedrock: route({
      id: 'bedrock',
      protocol: 'messages',
      sessionKeyField: 'bedrockApiKey',
      origin: 'credential',
      efforts: CLAUDE_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    // Claude deployed in a Microsoft Foundry resource, through its Anthropic Messages endpoint.
    'foundry-claude': route({
      id: 'foundry-claude',
      protocol: 'messages',
      sessionKeyField: 'foundryApiKey',
      origin: 'credential',
      efforts: CLAUDE_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    daybreak: route({
      id: 'daybreak',
      protocol: 'responses',
      sessionKeyField: 'openaiApiKey',
      origin: OPENAI_API,
      efforts: OPENAI_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    'daybreak-bedrock': route({
      id: 'daybreak-bedrock',
      protocol: 'responses',
      sessionKeyField: 'bedrockApiKey',
      origin: 'credential',
      efforts: OPENAI_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    openai: route({
      id: 'openai',
      protocol: 'chat-completions',
      sessionKeyField: 'openaiApiKey',
      origin: OPENAI_API,
      efforts: OPENAI_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    gemini: route({
      id: 'gemini',
      protocol: 'chat-completions',
      sessionKeyField: 'geminiApiKey',
      origin: GEMINI_API,
      efforts: BASIC_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    grok: route({
      id: 'grok',
      protocol: 'chat-completions',
      sessionKeyField: 'xaiApiKey',
      origin: GROK_API,
      efforts: OPENAI_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    // Every other Bedrock model (DeepSeek, Mistral, Qwen, gpt-oss, Grok and more), through Bedrock Mantle's
    // OpenAI-compatible Chat Completions with the same Bedrock API key; Claude stays on bedrock.
    'bedrock-models': route({
      id: 'bedrock-models',
      protocol: 'chat-completions',
      sessionKeyField: 'bedrockApiKey',
      origin: 'credential',
      efforts: BASIC_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    // Any model deployed in a Microsoft Foundry resource (GPT, Grok, DeepSeek, Llama, Mistral and more), through
    // its OpenAI-compatible v1 Chat Completions; the model is the deployment name.
    foundry: route({
      id: 'foundry',
      protocol: 'chat-completions',
      sessionKeyField: 'foundryApiKey',
      origin: 'credential',
      efforts: BASIC_EFFORTS,
      missingKey: ADD_KEY,
      headers: null,
    }),
    copilot: route({
      id: 'copilot',
      protocol: 'chat-completions',
      sessionKeyField: 'copilotToken',
      origin: COPILOT_API,
      efforts: BASIC_EFFORTS,
      missingKey: COPILOT_SIGN_IN,
      headers: COPILOT_HEADERS,
    }),
    codex: route({
      id: 'codex',
      protocol: 'codex',
      sessionKeyField: null,
      origin: null,
      efforts: OPENAI_EFFORTS,
      missingKey: null,
      headers: null,
    }),
    lmstudio: route({
      id: 'lmstudio',
      protocol: 'chat-completions',
      sessionKeyField: null,
      origin: 'lmstudio',
      efforts: BASIC_EFFORTS,
      missingKey: null,
      headers: null,
    }),
  }),
);

const MODEL_PROVIDERS = Object.freeze(Object.keys(ROUTES));
/** Every request field a session key is read from, once each, in registry order. */
const SESSION_KEY_FIELDS = Object.freeze([
  ...new Set(MODEL_PROVIDERS.map(id => ROUTES[id].sessionKeyField).filter(Boolean)),
]);

/**
 * The model text every provider shares a check for: a string of at most 200 characters, not blank unless the
 * provider allows its own default (Codex). Returned untrimmed; the caller trims once.
 */
function checkModel(model, { allowEmpty = false } = {}) {
  if (typeof model !== 'string' || (!allowEmpty && !model.trim()) || model.length > 200)
    throw new HttpError('Choose a model in Settings before running');
  return model;
}

/** Claude and Claude Code: an explicit model always wins; otherwise the policy default for the purpose. */
const policyDefault = (message, { purpose, defaultModel }) =>
  checkModel(
    message.model == null || (typeof message.model === 'string' && !message.model.trim())
      ? defaultModel(purpose)
      : message.model,
  );

/** A provider with exactly one model: it is the default, and any other is refused with this provider's message. */
/**
 * A Bedrock model or inference profile ID without its cross-region prefix (us., eu., apac., global., ...), so
 * 'us.anthropic.claude-…' and 'anthropic.claude-…' name the same family. An ARN is returned unchanged.
 */
const bedrockModelFamily = model =>
  model.trim().replace(/^(?:us|eu|apac|global|jp|au|ca|us-gov)\./, '');
const DAYBREAK_BEDROCK = /^openai\.gpt-daybreak/;

const onlyModel = (id, refusal) => message => {
  const model = checkModel(message.model || id);
  if (model.trim() !== id) throw new HttpError(refusal);
  return model;
};

/**
 * Model rules, keyed by provider; a provider without one takes checkModel(message.model). Each is a pure function
 * (message, { purpose, defaultModel }) that returns the untrimmed model or throws, after the shared check.
 */
const MODEL_RULES = Object.freeze(
  Object.assign(Object.create(null), {
    claude: policyDefault,
    'claude-code': policyDefault,
    bedrock: message => {
      const model = checkModel(message.model);
      const family = bedrockModelFamily(model);
      if (DAYBREAK_BEDROCK.test(family))
        throw new HttpError('Choose Daybreak Blue on Bedrock for the Daybreak Blue model');
      // Claude, an ARN (an application inference profile) and anything without a vendor prefix stay here.
      if (/^[a-z0-9-]+\./.test(family) && !/^anthropic\./.test(family) && !/^arn:/.test(family))
        throw new HttpError('Choose Bedrock (other models) for models other than Claude');
      return model;
    },
    'bedrock-models': message => {
      const model = checkModel(message.model);
      const family = bedrockModelFamily(model);
      if (/^anthropic\./.test(family))
        throw new HttpError('Choose Amazon Bedrock under Claude for Claude models');
      if (DAYBREAK_BEDROCK.test(family))
        throw new HttpError('Choose Daybreak Blue on Bedrock for the Daybreak Blue model');
      return model;
    },
    daybreak: onlyModel('gpt-6-sol', 'Daybreak Blue through OpenAI uses gpt-6-sol'),
    'daybreak-bedrock': onlyModel(
      'openai.gpt-daybreak-blue-5.6-sol',
      'Choose the Daybreak Blue Bedrock model',
    ),
    // An empty model lets the Codex CLI use its own default; Daybreak selection picks gpt-6-sol.
    codex: message =>
      checkModel(message.model || (message.codexDaybreak === true ? 'gpt-6-sol' : ''), {
        allowEmpty: true,
      }),
    lmstudio: message => checkModel(message.lmstudioModel || message.model),
  }),
);

/** The descriptor for a registered provider id; anything else (another case, an inherited name, a non-string) is refused. */
function modelProvider(id) {
  if (typeof id !== 'string' || !Object.hasOwn(ROUTES, id))
    throw new HttpError('Unknown model provider');
  return ROUTES[id];
}

/** The model rule for a registered provider id, or null when it has none. */
function modelRule(id) {
  return Object.hasOwn(MODEL_RULES, modelProvider(id).id) ? MODEL_RULES[id] : null;
}

module.exports = {
  MODEL_PROVIDERS,
  PROTOCOLS,
  HTTP_PROTOCOLS,
  SESSION_KEY_FIELDS,
  modelProvider,
  modelRule,
  checkModel,
  OPENAI_API,
  GEMINI_API,
  COPILOT_API,
  COPILOT_HEADERS,
  GROK_API,
  bedrockModelFamily,
};
