'use strict';

/**
 * Microsoft Foundry credentials: an API key and the resource it belongs to. The resource name is the only user value
 * that enters a hostname (https://<resource>.services.ai.azure.com), so it is checked against Azure's custom
 * subdomain rule and never taken as a URL, host, port or path. Two routes share the key and the resource:
 *   foundry         the OpenAI-compatible v1 API (/openai/v1), for any deployed model; the model is the deployment
 *   foundry-claude  Claude deployments, through the Anthropic Messages endpoint (/anthropic/v1/messages)
 * Resolution order, as for the other providers: the key typed for this session, then the environment, then (for
 * Claude, as Claude Code reads it) the env block of ~/.claude/settings.json.
 *   Key:      AZURE_FOUNDRY_API_KEY; for Claude also ANTHROPIC_FOUNDRY_API_KEY
 *   Resource: the session's resource, then AZURE_FOUNDRY_RESOURCE, then ANTHROPIC_FOUNDRY_RESOURCE
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { HttpError } = require('./http.cjs');

const text = value => (typeof value === 'string' ? value.trim() : '');
// Azure custom subdomains: 2-64 letters, digits and hyphens, starting and ending with a letter or digit.
const RESOURCE = /^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/;

function settingsEnv(home) {
  try {
    const env = JSON.parse(
      fs.readFileSync(path.join(home, '.claude', 'settings.json'), 'utf8'),
    ).env;
    return env && typeof env === 'object' ? env : {};
  } catch {
    return {};
  }
}

/** The Foundry resource name, lower-cased, or '' when none is configured; anything else is refused. */
function foundryResource(resource, env = process.env, settings = {}) {
  const value = (
    text(resource) ||
    text(env.AZURE_FOUNDRY_RESOURCE) ||
    text(env.ANTHROPIC_FOUNDRY_RESOURCE) ||
    text(settings.ANTHROPIC_FOUNDRY_RESOURCE)
  ).toLowerCase();
  if (value && !RESOURCE.test(value))
    throw new HttpError(
      'Enter a Microsoft Foundry resource name such as my-foundry (letters, digits and hyphens, not a URL)',
    );
  return value;
}

/**
 * { key, source, resource, baseUrl } for a Foundry route. baseUrl is null while no resource is configured, so a run
 * is refused before any request; a key is still reported, so Settings can say what is missing.
 */
function foundryCredential(
  provider,
  sessionKey,
  { env = process.env, home = os.homedir(), resource } = {},
) {
  const claude = provider === 'foundry-claude';
  const settings = claude ? settingsEnv(home) : {};
  const name = foundryResource(resource, env, settings);
  const endpoint = name
    ? {
        resource: name,
        baseUrl: `https://${name}.services.ai.azure.com/${claude ? 'anthropic' : 'openai/v1'}`,
      }
    : {
        resource: null,
        baseUrl: null,
        missingAddress: 'Enter your Microsoft Foundry resource name in Settings',
      };
  if (text(sessionKey)) return { key: text(sessionKey), source: 'session', ...endpoint };
  const names = claude
    ? ['AZURE_FOUNDRY_API_KEY', 'ANTHROPIC_FOUNDRY_API_KEY']
    : ['AZURE_FOUNDRY_API_KEY'];
  for (const [values, prefix] of [
    [env, ''],
    [settings, '~/.claude/settings.json '],
  ])
    for (const name of names)
      if (text(values[name]))
        return {
          key: text(values[name]),
          source: prefix ? `${prefix}(${name})` : name,
          ...endpoint,
        };
  return { key: '', source: null, ...endpoint };
}

module.exports = { foundryCredential, foundryResource };
