'use strict';

/**
 * Test-only reader for src/threatlint/data/integrations.json, the reference copy of the provider lists.
 * Nothing at runtime reads the catalog: every product list stays a literal, and the drift tests compare
 * each literal with this file so adding a provider names every copy still to update.
 */
const fs = require('node:fs');
const path = require('node:path');

const CATALOG_FILE = path.resolve(
  __dirname,
  '..',
  '..',
  '..',
  'src',
  'threatlint',
  'data',
  'integrations.json',
);
const ID = /^[a-z][a-z0-9-]{0,39}$/;
const CONTROLS = /[\p{Cc}\p{Cf}]/u;
const SOURCE_FIELDS = [
  'id',
  'label',
  'shortLabel',
  'apiOrigin',
  'gitOrigin',
  'tokenPermissions',
  'xshellFleet',
  'fixPullRequests',
];
const FLAGS = ['xshellFleet', 'fixPullRequests'];
// Workbench-only source-manager providers (GitHub Enterprise): no Python gate, fleet or Connect source form names them.
const WORKBENCH_FIELDS = SOURCE_FIELDS.filter(field => !FLAGS.includes(field));

function httpsOrigin(value) {
  if (value === null) return true;
  if (typeof value !== 'string') return false;
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return url.protocol === 'https:' && url.origin === value;
}

function uniqueIds(ids) {
  const seen = new Set();
  for (const id of ids) {
    if (typeof id !== 'string' || !ID.test(id))
      throw new Error(`integrations.json: invalid id ${JSON.stringify(id)}`);
    if (seen.has(id)) throw new Error(`integrations.json: duplicate id ${id}`);
    seen.add(id);
  }
}

/** Returns the value unchanged when it is a well-formed version 1 catalog; throws a named reason otherwise. */
function validateCatalog(value) {
  if (value?.version !== 1) throw new Error('integrations.json: version must be 1');
  if (!Array.isArray(value.sourceProviders) || !Array.isArray(value.modelProviders))
    throw new Error('integrations.json: sourceProviders and modelProviders must be lists');
  const workbench = value.workbenchSourceProviders ?? [];
  if (!Array.isArray(workbench))
    throw new Error('integrations.json: workbenchSourceProviders must be a list');
  uniqueIds([...value.sourceProviders, ...workbench].map(provider => provider?.id));
  uniqueIds(value.modelProviders);
  for (const provider of [...value.sourceProviders, ...workbench]) {
    const fields = workbench.includes(provider) ? WORKBENCH_FIELDS : SOURCE_FIELDS;
    const where = `integrations.json: ${provider.id}`;
    const extra = Object.keys(provider).filter(key => !fields.includes(key));
    if (extra.length) throw new Error(`${where} has unexpected fields: ${extra.join(', ')}`);
    for (const key of ['label', 'shortLabel']) {
      const label = provider[key];
      if (typeof label !== 'string' || !label || label.length > 64 || CONTROLS.test(label))
        throw new Error(
          `${where}.${key} must be 1-64 characters without control or format characters`,
        );
    }
    for (const key of ['apiOrigin', 'gitOrigin'])
      if (!httpsOrigin(provider[key]))
        throw new Error(`${where}.${key} must be an https origin or null`);
    if (typeof provider.tokenPermissions !== 'string' || !provider.tokenPermissions.trim())
      throw new Error(`${where}.tokenPermissions must be nonempty text`);
    for (const flag of FLAGS.filter(name => fields.includes(name)))
      if (typeof provider[flag] !== 'boolean')
        throw new Error(`${where}.${flag} must be true or false`);
  }
  return value;
}

function loadCatalog(file = CATALOG_FILE) {
  return validateCatalog(JSON.parse(fs.readFileSync(file, 'utf8')));
}

/** Source provider ids in catalog order, optionally only those with a flag set. */
function sourceProviderIds(catalog, flag) {
  if (flag !== undefined && !FLAGS.includes(flag))
    throw new Error(`Unknown source provider flag ${flag}`);
  return catalog.sourceProviders
    .filter(provider => flag === undefined || provider[flag])
    .map(provider => provider.id);
}

/** The Workbench-only source-manager provider ids, in catalog order. */
function workbenchSourceProviderIds(catalog) {
  return (catalog.workbenchSourceProviders ?? []).map(provider => provider.id);
}

function modelProviderIds(catalog) {
  return [...catalog.modelProviders];
}

function sourceProvider(catalog, id) {
  return catalog.sourceProviders.find(provider => provider.id === id);
}

module.exports = {
  CATALOG_FILE,
  loadCatalog,
  validateCatalog,
  sourceProviderIds,
  workbenchSourceProviderIds,
  modelProviderIds,
  sourceProvider,
};
