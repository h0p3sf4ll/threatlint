'use strict';

/**
 * How a review runs on an organization's connection to a model service
 * (integration-providers.cjs), and what it can choose a model from. Only the connection counts: its
 * key, address, model and effort. No key, address or region of this computer's environment, sign-ins
 * or settings files stands in for a value that is missing; it is refused.
 *
 *   MODEL_FIELDS                      the fields of a model service that say what runs, not where
 *   serviceName(provider)             the company or cloud, for a sentence
 *   routeOf(connection)               the provider of ../model-providers.cjs that runs its model
 *   modelSettings(connection, purpose)  what runModel (../pipeline.cjs) takes. connection is the opened
 *                                     one: { provider, apiKey, model, effort, family, ...address }
 *   checkModel(fields)                refuses a model that could not run, before it is saved
 *   listModels(connection, network)   -> { models: [{ id, name }], manual }: what the key can use.
 *                                     manual says that the service cannot name them all, so a person
 *                                     may have to type one. A refusal never holds the key
 */
const os = require('node:os');
const { HttpError } = require('../http.cjs');
const { bedrockModelFamily, modelProvider, modelRule } = require('../model-providers.cjs');

const MODEL_FIELDS = Object.freeze(['model', 'effort', 'family']);
const SERVICES = Object.freeze({
  claude: 'Anthropic',
  bedrock: 'Amazon Bedrock',
  foundry: 'Microsoft Foundry',
  openai: 'OpenAI',
  gemini: 'Google Gemini',
  grok: 'xAI Grok',
});
/** The address a key of this service is only sent to. */
const REQUIRED_ADDRESS = Object.freeze({ bedrock: 'region', foundry: 'resource' });
const MAX_MODELS = 2000;
const MAX_NAME = 200;

const serviceName = provider => SERVICES[provider] ?? provider;

function bedrockRoute(model) {
  const family = bedrockModelFamily(model);
  if (/^openai\.gpt-daybreak/.test(family)) return 'daybreak-bedrock';
  // Claude, an ARN and anything without a vendor prefix are Claude's, as in model-providers.cjs.
  return /^[a-z0-9-]+\./.test(family) && !/^anthropic\./.test(family)
    ? 'bedrock-models'
    : 'bedrock';
}

function routeOf({ provider, model = '', family = '' }) {
  if (!Object.hasOwn(SERVICES, provider))
    throw new HttpError('This connection is not a model service');
  if (provider === 'bedrock') return bedrockRoute(model);
  if (provider !== 'foundry') return provider;
  if (family === 'claude') return 'foundry-claude';
  if (family === 'other') return 'foundry';
  throw new HttpError('Choose whether the Microsoft Foundry deployment is a Claude model');
}

/** The connection's own key and address, in the shape of configuredKey (../model-catalog.cjs). */
function credentialOf(route, { provider, apiKey, model, ...fields }) {
  const key = typeof apiKey === 'string' ? apiKey.trim() : '';
  if (!key) throw new HttpError(`The ${serviceName(provider)} connection has no API key`, 412);
  const address = REQUIRED_ADDRESS[provider];
  if (address && !fields[address])
    throw new HttpError(`The ${serviceName(provider)} connection has no ${address}`, 412);
  const { configuredKey } = require('../model-catalog.cjs');
  // With an empty environment and no home folder, nothing of this computer can be found.
  const nothing = { env: {}, home: os.devNull };
  const { region, resource, baseUrl } = fields;
  const credential = configuredKey(route, key, { ...nothing, region, resource, model });
  return provider === 'claude' && baseUrl ? { ...credential, baseUrl } : credential;
}

function modelSettings(connection, purpose) {
  const { resolveModelRoute } = require('../model-route.cjs');
  const { normalizeEffort } = require('../effort.cjs');
  const route = routeOf(connection);
  const { model, effort } = connection;
  return resolveModelRoute(
    modelProvider(route),
    { model, effort },
    {
      purpose,
      modelRule: modelRule(route),
      configuredKey: () => credentialOf(route, connection),
      validateBaseUrl: () => null,
      // A connection without a model is refused: no default takes its place.
      defaultModel: () => '',
      normalizeEffort,
    },
  );
}

/** What a run would refuse, asked without a key. */
const checkModel = fields => void modelSettings({ ...fields, apiKey: 'unknown' }, 'review');

async function listModels(connection, { fetchImpl = fetch } = {}) {
  const { provider } = connection;
  // Its key cannot ask Microsoft Foundry for the deployments, so their names are typed.
  if (provider === 'foundry') return { models: [], manual: true };
  const catalog = require('../model-catalog.cjs');
  const routes =
    provider !== 'bedrock'
      ? [provider]
      : connection.region === 'us-east-2'
        ? ['daybreak-bedrock', 'bedrock-models']
        : ['bedrock-models'];
  const key = connection.apiKey.trim();
  const clean = text => String(text).split(key).join('[REDACTED]');
  try {
    const lists = await Promise.all(
      routes.map(route =>
        catalog.listModels(route, credentialOf(route, { ...connection, model: '' }), { fetchImpl }),
      ),
    );
    return {
      models: lists
        .flat()
        .slice(0, MAX_MODELS)
        .map(({ id, name }) => ({
          id: clean(id).slice(0, MAX_NAME),
          name: clean(name).slice(0, MAX_NAME),
        })),
      // Bedrock lists its other models, but not Claude.
      manual: provider === 'bedrock',
    };
  } catch (error) {
    if (!(error instanceof HttpError)) throw new HttpError('Cannot load the model list', 502);
    throw new HttpError(clean(error.message).slice(0, 2000), error.status);
  }
}

module.exports = { MODEL_FIELDS, serviceName, routeOf, modelSettings, checkModel, listModels };
