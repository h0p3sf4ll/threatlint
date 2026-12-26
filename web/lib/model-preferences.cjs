'use strict';

/** Non-secret model choices live with the Workbench, independent of its HTTP port. */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { HttpError } = require('./http.cjs');
const { validateBaseUrl } = require('./providers.cjs');
const { normalizeEffort } = require('./effort.cjs');
const { MODEL_PROVIDERS } = require('./model-providers.cjs');

// The frozen route registry is the literal gate: exactly its ids are accepted.
const PROVIDERS = new Set(MODEL_PROVIDERS);
// Accept the obsolete authorization field from saved files and older clients, but
// discard it: choosing a provider no longer requires a separate sharing flag.
const FIELDS = new Set([
  'provider',
  'models',
  'efforts',
  'codexDaybreak',
  'bedrockRegion',
  'foundryResource',
  'lmstudioUrl',
  'remoteAuthorizations',
  'organizationChoices',
]);
const MAX_FILE_BYTES = 64 * 1024;
// Whether a person's reviews in an organization use its model or their own (organization-model.cjs).
const CHOICES = new Set(['organization', 'own']);
const MAX_CHOICES = 200;
const ORGANIZATION_ID = /^org_[A-Za-z0-9]{1,128}$/;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function normalizePreferences(value) {
  if (!object(value) || Object.keys(value).some(key => !FIELDS.has(key)))
    throw new HttpError('Model preferences contain unsupported fields');
  if (typeof value.provider !== 'string' || !PROVIDERS.has(value.provider))
    throw new HttpError('Choose a valid model provider');
  if (!object(value.models) || Object.keys(value.models).some(key => !PROVIDERS.has(key)))
    throw new HttpError('Model preferences need a valid model map');
  const models = {};
  for (const [provider, model] of Object.entries(value.models)) {
    if (typeof model !== 'string' || model.length > 200 || /[\x00-\x1f\x7f]/.test(model))
      throw new HttpError('Model IDs must be text of at most 200 characters');
    models[provider] = model.trim();
  }
  // Effort is optional per provider; an empty value means the provider or model default.
  let efforts;
  if (value.efforts !== undefined) {
    if (!object(value.efforts) || Object.keys(value.efforts).some(key => !PROVIDERS.has(key)))
      throw new HttpError('Model preferences need a valid effort map');
    efforts = {};
    for (const [provider, level] of Object.entries(value.efforts)) {
      const effort = normalizeEffort(provider, level);
      if (effort === null) throw new HttpError(`Choose a supported effort level for ${provider}`);
      if (effort) efforts[provider] = effort;
    }
  }
  let organizationChoices;
  if (value.organizationChoices !== undefined) {
    const choices = object(value.organizationChoices)
      ? Object.entries(value.organizationChoices)
      : null;
    if (
      !choices ||
      choices.length > MAX_CHOICES ||
      choices.some(([org, choice]) => !ORGANIZATION_ID.test(org) || !CHOICES.has(choice))
    )
      throw new HttpError('Model preferences need a valid choice for each organization');
    organizationChoices = Object.fromEntries(choices);
  }
  if (value.codexDaybreak !== undefined && typeof value.codexDaybreak !== 'boolean')
    throw new HttpError('Codex Daybreak preference must be true or false');
  const bedrockRegion = value.bedrockRegion === undefined ? '' : value.bedrockRegion;
  if (
    typeof bedrockRegion !== 'string' ||
    bedrockRegion.length > 64 ||
    (bedrockRegion.trim() && !/^[a-z]{2,5}(?:-[a-z0-9]+)+-\d{1,2}$/.test(bedrockRegion.trim()))
  )
    throw new HttpError('Enter a valid AWS region');
  // A Microsoft Foundry resource name (it becomes <name>.services.ai.azure.com), never a URL.
  const foundryResource = value.foundryResource === undefined ? '' : value.foundryResource;
  if (
    typeof foundryResource !== 'string' ||
    foundryResource.length > 64 ||
    (foundryResource.trim() && !/^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/i.test(foundryResource.trim()))
  )
    throw new HttpError('Enter a Microsoft Foundry resource name such as my-foundry');
  if (
    value.lmstudioUrl !== undefined &&
    (typeof value.lmstudioUrl !== 'string' || value.lmstudioUrl.length > 2048)
  )
    throw new HttpError('Enter a valid model-server URL');
  let lmstudioUrl;
  try {
    lmstudioUrl = validateBaseUrl(value.lmstudioUrl);
  } catch {
    throw new HttpError(
      'Use a model-server URL without credentials, query, or fragment; remote servers require HTTPS',
    );
  }
  return {
    provider: value.provider,
    models,
    ...(efforts ? { efforts } : {}),
    codexDaybreak: value.codexDaybreak ?? false,
    bedrockRegion: bedrockRegion.trim(),
    // Only when set, so a preferences file without Foundry stays as it was.
    ...(foundryResource.trim() ? { foundryResource: foundryResource.trim().toLowerCase() } : {}),
    lmstudioUrl,
    ...(organizationChoices ? { organizationChoices } : {}),
  };
}

function createModelPreferences(directory) {
  const filename = directory ? path.join(directory, 'model-preferences.json') : null;
  let memory = null;

  function read() {
    if (!filename) return structuredClone(memory);
    let raw;
    try {
      const stats = fs.lstatSync(filename);
      if (!stats.isFile() || stats.size > MAX_FILE_BYTES)
        throw new Error('Invalid preferences file');
      raw = fs.readFileSync(filename, 'utf8');
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw new HttpError(
        'Saved model preferences could not be read; the original file was preserved',
        500,
      );
    }
    try {
      return normalizePreferences(JSON.parse(raw));
    } catch {
      throw new HttpError(
        'Saved model preferences are invalid; the original file was preserved',
        500,
      );
    }
  }

  function save(value) {
    const normalized = normalizePreferences(value);
    // Never hide a read error by replacing an existing unreadable or damaged file.
    read();
    if (!filename) {
      memory = normalized;
      return structuredClone(memory);
    }
    const temporary = `${filename}.${crypto.randomUUID()}.tmp`;
    try {
      fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
      fs.writeFileSync(temporary, JSON.stringify(normalized, null, 2) + '\n', {
        mode: 0o600,
        flag: 'wx',
      });
      fs.renameSync(temporary, filename);
    } catch {
      try {
        fs.unlinkSync(temporary);
      } catch {
        /* no temporary file may have been created */
      }
      throw new HttpError(
        'Model preferences could not be saved; previous preferences were preserved',
        500,
      );
    }
    return normalized;
  }

  return { read, save };
}

module.exports = { createModelPreferences, normalizePreferences };
