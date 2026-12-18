'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  CATALOG_FILE,
  loadCatalog,
  validateCatalog,
  sourceProviderIds,
  workbenchSourceProviderIds,
  modelProviderIds,
} = require('./helpers/integration-catalog.cjs');

const SOURCE_IDS = ['github', 'azure-devops', 'bitbucket', 'bitbucket-server', 'gitlab'];
const MODEL_IDS = [
  'claude',
  'claude-code',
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
  'codex',
  'lmstudio',
];

const shipped = () => JSON.parse(fs.readFileSync(CATALOG_FILE, 'utf8'));

describe('Feature: The integration catalog is one reference file in the Python package data', () => {
  it('Scenario: Given the repository, when the catalog path is resolved, then it is src/threatlint/data/integrations.json', () => {
    const expected = path.resolve(__dirname, '..', '..', 'src', 'threatlint', 'data');
    assert.equal(CATALOG_FILE, path.join(expected, 'integrations.json'));
    assert.equal(fs.statSync(CATALOG_FILE).isFile(), true);
    assert.equal(fs.readFileSync(CATALOG_FILE).includes(13), false, 'LF line endings only');
  });

  it('Scenario: Given the shipped catalog, when loaded, then it holds version 1, the five source providers and the fourteen model providers in Workbench order', () => {
    const catalog = loadCatalog();
    assert.equal(catalog.version, 1);
    assert.deepEqual(Object.keys(catalog), [
      'version',
      'about',
      'sourceProviders',
      'workbenchSourceProviders',
      'modelProviders',
    ]);
    assert.deepEqual(sourceProviderIds(catalog), SOURCE_IDS);
    assert.deepEqual(workbenchSourceProviderIds(catalog), [
      'github-enterprise-cloud',
      'github-enterprise-server',
    ]);
    assert.deepEqual(modelProviderIds(catalog), MODEL_IDS);
  });

  it('Scenario: Given the shipped catalog, when a flag is named, then only the providers with that flag true are listed, in catalog order', () => {
    const catalog = loadCatalog();
    assert.deepEqual(sourceProviderIds(catalog, 'xshellFleet'), SOURCE_IDS);
    assert.deepEqual(sourceProviderIds(catalog, 'fixPullRequests'), SOURCE_IDS);
    assert.throws(() => sourceProviderIds(catalog, 'unknownFlag'), /Unknown source provider flag/);
  });

  it('Scenario: Given the shipped catalog, when each source provider is read, then it has exactly the documented fields, and a Workbench-only one has no CLI flags', () => {
    for (const provider of loadCatalog().workbenchSourceProviders)
      assert.deepEqual(
        Object.keys(provider),
        ['id', 'label', 'shortLabel', 'apiOrigin', 'gitOrigin', 'tokenPermissions'],
        provider.id,
      );
    for (const provider of loadCatalog().sourceProviders)
      assert.deepEqual(
        Object.keys(provider),
        [
          'id',
          'label',
          'shortLabel',
          'apiOrigin',
          'gitOrigin',
          'tokenPermissions',
          'xshellFleet',
          'fixPullRequests',
        ],
        provider.id,
      );
  });
});

describe('Feature: A malformed catalog is refused with a named reason', () => {
  const mutate = change => {
    const value = shipped();
    change(value);
    return value;
  };
  const cases = [
    ['a version other than 1', value => (value.version = 2), /version must be 1/],
    [
      'a duplicate source id',
      value => value.sourceProviders.push({ ...value.sourceProviders[0] }),
      /duplicate id github/,
    ],
    ['a duplicate model id', value => value.modelProviders.push('claude'), /duplicate id claude/],
    [
      'an id outside the id pattern',
      value => (value.sourceProviders[0].id = 'GitHub'),
      /invalid id "GitHub"/,
    ],
    [
      'a model id outside the id pattern',
      value => (value.modelProviders[0] = 'claude code'),
      /invalid id "claude code"/,
    ],
    [
      'an origin that is not https',
      value => (value.sourceProviders[0].apiOrigin = 'http://api.github.com'),
      /github\.apiOrigin must be an https origin or null/,
    ],
    [
      'an origin with a path',
      value => (value.sourceProviders[0].gitOrigin = 'https://github.com/acme'),
      /github\.gitOrigin must be an https origin or null/,
    ],
    [
      'an origin with userinfo',
      value => (value.sourceProviders[0].apiOrigin = 'https://user@api.github.com'),
      /github\.apiOrigin must be an https origin or null/,
    ],
    [
      'an origin with a query or fragment',
      value => (value.sourceProviders[4].apiOrigin = 'https://gitlab.com?x=1'),
      /gitlab\.apiOrigin must be an https origin or null/,
    ],
    [
      'an empty label',
      value => (value.sourceProviders[0].label = ''),
      /github\.label must be 1-64 characters without control or format characters/,
    ],
    [
      'a label with a control character',
      value => (value.sourceProviders[0].shortLabel = 'Git\u0007Hub'),
      /github\.shortLabel must be 1-64 characters/,
    ],
    [
      'a label with a format character',
      value => (value.sourceProviders[0].label = 'Git\u200BHub'),
      /github\.label must be 1-64 characters/,
    ],
    [
      'a flag that is not a boolean',
      value => (value.sourceProviders[0].xshellFleet = 'yes'),
      /github\.xshellFleet must be true or false/,
    ],
    [
      'an unexpected field',
      value => (value.sourceProviders[0].extra = true),
      /github has unexpected fields: extra/,
    ],
    [
      'a Workbench-only provider that repeats a source id',
      value =>
        value.workbenchSourceProviders.push({ ...value.workbenchSourceProviders[0], id: 'github' }),
      /duplicate id github/,
    ],
    [
      'a Workbench-only provider with a CLI flag',
      value => (value.workbenchSourceProviders[0].xshellFleet = true),
      /github-enterprise-cloud has unexpected fields: xshellFleet/,
    ],
    [
      'a missing token permission',
      value => (value.sourceProviders[0].tokenPermissions = ''),
      /github\.tokenPermissions must be nonempty text/,
    ],
  ];
  for (const [name, change, reason] of cases) {
    it(`Scenario: Given a catalog with ${name}, when validated, then it is refused`, () => {
      assert.throws(() => validateCatalog(mutate(change)), reason);
    });
  }

  it('Scenario: Given the shipped catalog, when validated, then it is accepted unchanged', () => {
    const value = shipped();
    assert.equal(validateCatalog(value), value);
    assert.deepEqual(value, shipped());
  });
});
