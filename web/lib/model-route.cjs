'use strict';

/**
 * Resolves one model provider route (a descriptor from model-providers.cjs) and a client message into the
 * settings runModel uses: provider, key, model, effort, base URL and headers. Only server-chosen values are
 * returned; the client never picks a host, header or transport.
 *
 * It is pure: the credential lookup, the LM Studio URL check, the Claude model policy and the effort check come in
 * through `seams`, so the conformance suite can run it against deliberately broken descriptors. It supplies no
 * default that routes anything: a keyed route reads only its own session key field, a keyless route never looks a
 * credential up, and an HTTP route whose host does not resolve is refused instead of reaching an SDK default host.
 * Checks run in a fixed order: credential (including its region), missing key, model, effort, base URL.
 */
const { HttpError } = require('./http.cjs');
const { HTTP_PROTOCOLS, checkModel } = require('./model-providers.cjs');

/** The one refusal for an HTTP route without a base URL, here and in runModel (pipeline.cjs). */
const NO_ADDRESS = 'The model provider resolved no API address; the run was not sent';

/**
 * The base URL a route's origin names; null for a CLI. A route whose protocol is in HTTP_PROTOCOLS and resolves
 * no base URL is refused. Only a fixed origin must be an https URL: a 'credential' origin takes the base URL the
 * credential resolver returns, and LM Studio the URL validateBaseUrl accepts.
 */
function routeBaseUrl(route, credential, message, validateBaseUrl) {
  if (!HTTP_PROTOCOLS.includes(route.protocol)) return null;
  let baseUrl;
  if (route.origin === 'credential') baseUrl = credential.baseUrl;
  else if (route.origin === 'lmstudio') baseUrl = validateBaseUrl(message.lmstudioUrl);
  else if (typeof route.origin === 'string' && route.origin.startsWith('https://'))
    baseUrl = route.origin;
  // A credential that names what is missing (a Microsoft Foundry resource) is the user's to fix in Settings.
  if ((typeof baseUrl !== 'string' || !baseUrl) && credential?.missingAddress)
    throw new HttpError(credential.missingAddress);
  if (typeof baseUrl !== 'string' || !baseUrl) throw new HttpError(NO_ADDRESS, 500);
  return baseUrl;
}

/**
 * seams: { purpose, modelRule (the provider's model rule or null), configuredKey, validateBaseUrl, defaultModel,
 * normalizeEffort }.
 */
function resolveModelRoute(
  route,
  message,
  { purpose, modelRule, configuredKey, validateBaseUrl, defaultModel, normalizeEffort },
) {
  const provider = route.id;
  const keyed = route.sessionKeyField !== null;
  const credential = keyed
    ? configuredKey(provider, message[route.sessionKeyField], {
        region: message.bedrockRegion,
        // The Microsoft Foundry resource names the host; Bedrock Mantle's path depends on the model.
        resource: message.foundryResource,
        model: message.model,
      })
    : { key: null };
  const key = credential.key;
  // Daybreak is also available through the user's signed-in Codex account. API keys stay authoritative; without
  // one, Codex authenticates its own request, and neither a key nor a base URL is passed on.
  const codexDaybreak = provider === 'daybreak' && !key;
  // Claude Code takes a token from `claude setup-token` when one is given (the web version's only way to sign it
  // in); without one, the CLI uses its own login, and a missing login is reported by the run.
  const claudeCodeLogin = provider === 'claude-code' && !key;
  if (keyed && !key && !codexDaybreak && !claudeCodeLogin) throw new HttpError(route.missingKey);
  const model = modelRule
    ? modelRule(message, { purpose, defaultModel })
    : checkModel(message.model);
  const effort = normalizeEffort(provider, message.effort);
  if (effort === null)
    throw new HttpError('Choose a supported effort level for this provider in Settings');
  const baseUrl = codexDaybreak ? null : routeBaseUrl(route, credential, message, validateBaseUrl);
  return {
    provider,
    key: codexDaybreak || claudeCodeLogin ? null : key,
    bearer: !!credential.bearer,
    model: model.trim(),
    ...(effort ? { effort } : {}),
    baseUrl,
    // settings.transport here means only the Daybreak Codex fallback (read by runModel in pipeline.cjs). It is not
    // the adapter selector: that is the descriptor's protocol, which the Python registry calls protocol too.
    ...(codexDaybreak ? { transport: 'codex' } : {}),
    daybreakBlue: codexDaybreak || (provider === 'codex' && message.codexDaybreak === true),
    headers: route.headers === null ? undefined : route.headers,
  };
}

module.exports = { resolveModelRoute, NO_ADDRESS };
