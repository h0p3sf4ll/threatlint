'use strict';

/**
 * The literal provider lists and maps in web/ that a scenario below names, the #scm-provider options, the
 * Settings provider radios and the MCP provider enums are compared with src/threatlint/data/integrations.json.
 * The literal copies stay literals on purpose (gates with defaults route credentials, and the MCP source provider
 * enum and pinned responses are published bytes); this test names each of those copies that a catalog edit leaves
 * behind. The MCP model provider enums are not literals: they derive from MODEL_PROVIDERS in lib/model-providers.cjs,
 * and `npm --prefix web run docs:mcp:check` makes any change to the published tool schema deliberate. The
 * Workbench model provider lists in lib/ derive from the frozen registry in lib/model-providers.cjs, itself a
 * literal gate, so the registry and the running values are compared here; model-provider-conformance.test.cjs
 * holds each provider's reviewed contract.
 * It covers lists, not dispatch: the source-manager dispatch is one adapter per provider in lib/scm-providers,
 * held by scm-adapter-conformance.test.cjs instead; SAVED_TOKEN_NAMES is checked only as a subset, and the
 * ensemble provider selects in index.html (a chosen subset) are not compared. CONTRIBUTING.md says how to find
 * those.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js');
const { createMcpServer } = require('../lib/mcp.cjs');
const { SOURCE_MANAGER_CAPABILITIES } = require('../lib/scm.cjs');
const { MODEL_PROVIDERS } = require('../lib/model-discovery.cjs');
const { normalizePreferences } = require('../lib/model-preferences.cjs');
const { EFFORT_LEVELS } = require('../lib/effort.cjs');
const {
  loadCatalog,
  sourceProviderIds,
  workbenchSourceProviderIds,
  modelProviderIds,
  sourceProvider,
} = require('./helpers/integration-catalog.cjs');

const WEB = path.resolve(__dirname, '..');
const catalog = loadCatalog();
const read = relative => fs.readFileSync(path.join(WEB, relative), 'utf8');

/** The single match of pattern in a source file, or a failure that names the file and the declaration. */
function declaration(relative, pattern, what) {
  const matches = [...read(relative).matchAll(new RegExp(pattern.source, `${pattern.flags}g`))];
  assert.equal(
    matches.length,
    1,
    `${relative}: expected exactly one ${what}, found ${matches.length}`,
  );
  return matches[0][1];
}

/**
 * The [value, text] pairs of the #scm-provider options in index.html. The select is found by its id
 * whatever its attribute order and line breaks, and option text is trimmed with whitespace runs
 * collapsed, so a markup formatter's layout does not matter.
 */
function scmProviderOptions(html) {
  const selects = [
    ...html.matchAll(/<select\b[^>]*\bid="scm-provider"[^>]*>([\s\S]*?)<\/select>/g),
  ];
  assert.equal(
    selects.length,
    1,
    `index.html: expected exactly one #scm-provider select, found ${selects.length}`,
  );
  return [...selects[0][1].matchAll(/<option\b[^>]*\bvalue="([^"]*)"[^>]*>([^<]*)<\/option>/g)].map(
    match => [match[1], match[2].replace(/\s+/g, ' ').trim()],
  );
}

/** Quoted strings of an array literal body, in order. */
const strings = body => [...body.matchAll(/'([^']*)'/g)].map(match => match[1]);

/** Entries of a flat object literal body whose keys are ids and whose values are quoted strings. */
function entries(body, relative, what) {
  const lines = body
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean);
  return lines.map(line => {
    const match = /^'?([a-z][a-z0-9-]*)'?:\s*(.*?),?$/.exec(line);
    assert.ok(match, `${relative}: cannot read the ${what} entry ${JSON.stringify(line)}`);
    return [match[1], match[2]];
  });
}

describe('Feature: Workbench source provider copies match the integration catalog', () => {
  it('Scenario: Given SOURCE_MANAGER_CAPABILITIES, when compared with the catalog, then the source and then the Workbench-only providers match in order with equal origins and token permissions', () => {
    const providers = SOURCE_MANAGER_CAPABILITIES.providers;
    assert.deepEqual(Object.keys(providers), [
      ...sourceProviderIds(catalog),
      ...workbenchSourceProviderIds(catalog),
    ]);
    for (const [id, capability] of Object.entries(providers)) {
      const expected =
        sourceProvider(catalog, id) ||
        catalog.workbenchSourceProviders.find(provider => provider.id === id);
      assert.equal(capability.apiOrigin, expected.apiOrigin, `${id}.apiOrigin`);
      assert.equal(capability.gitOrigin, expected.gitOrigin, `${id}.gitOrigin`);
      assert.equal(
        capability.tokenPermissions,
        expected.tokenPermissions,
        `${id}.tokenPermissions`,
      );
    }
  });

  it('Scenario: Given two-shell-fleet.cjs SCAN_PROVIDERS, when compared with the catalog, then it lists the xshellFleet providers in order', () => {
    const body = declaration(
      'lib/two-shell-fleet.cjs',
      /const SCAN_PROVIDERS = Object\.freeze\(\[([^\]]*)\]\)/,
      'SCAN_PROVIDERS',
    );
    assert.deepEqual(strings(body), sourceProviderIds(catalog, 'xshellFleet'));
  });

  it('Scenario: Given routes/sources.cjs SAVED_TOKEN_NAMES, when compared with the catalog, then every saved-token label is the short label of a catalog provider', () => {
    const relative = 'lib/routes/sources.cjs';
    const body = declaration(
      relative,
      /const SAVED_TOKEN_NAMES = \{([^}]*)\}/,
      'SAVED_TOKEN_NAMES',
    );
    const names = entries(body, relative, 'SAVED_TOKEN_NAMES');
    assert.ok(names.length > 0, `${relative}: SAVED_TOKEN_NAMES is empty`);
    for (const [id, value] of names) {
      const provider = sourceProvider(catalog, id);
      assert.ok(provider, `${relative}: ${id} is not a catalog source provider`);
      assert.equal(strings(value)[0], provider.shortLabel, `${relative}: ${id}`);
    }
  });

  it('Scenario: Given sources-page.js PROVIDER_NAMES and PROVIDER_MARKS, when compared with the catalog, then names are the labels and marks cover every provider, in catalog order', () => {
    const relative = 'public/sources-page.js';
    const names = entries(
      declaration(relative, /const PROVIDER_NAMES = \{([^}]*)\}/, 'PROVIDER_NAMES'),
      relative,
      'PROVIDER_NAMES',
    );
    assert.deepEqual(
      names.map(([id, value]) => [id, strings(value)[0]]),
      catalog.sourceProviders.map(provider => [provider.id, provider.label]),
    );
    const marks = entries(
      declaration(relative, /const PROVIDER_MARKS = \{([^}]*)\}/, 'PROVIDER_MARKS'),
      relative,
      'PROVIDER_MARKS',
    );
    assert.deepEqual(
      marks.map(([id]) => id),
      sourceProviderIds(catalog),
    );
  });

  it('Scenario: Given two-shell.js PROVIDER_NAMES, when compared with the catalog, then names are the short labels in catalog order and only Bitbucket DC is overridden in result rows', () => {
    const relative = 'public/two-shell.js';
    const names = entries(
      declaration(relative, /const PROVIDER_NAMES = \{([^}]*)\}/, 'PROVIDER_NAMES'),
      relative,
      'PROVIDER_NAMES',
    );
    assert.deepEqual(
      names.map(([id, value]) => [id, strings(value)[0]]),
      catalog.sourceProviders.map(provider => [provider.id, provider.shortLabel]),
    );
    const overrides = [...read(relative).matchAll(/\{ \.\.\.PROVIDER_NAMES, ([^}]*)\}/g)];
    assert.deepEqual(
      overrides.map(match => match[1].trim()),
      ["'bitbucket-server': 'Bitbucket DC'"],
    );
  });

  it('Scenario: Given the index.html #scm-provider options, when compared with the catalog, then values are the ids and texts the labels, in catalog order', () => {
    assert.deepEqual(
      scmProviderOptions(read('public/index.html')),
      catalog.sourceProviders.map(provider => [provider.id, provider.label]),
    );
  });

  it('Scenario: Given the #scm-provider select with its attributes reordered and every tag and text on a line of its own, when its options are read, then they are the same, and a removed option is caught', () => {
    const html = read('public/index.html');
    const select = /<select\b[^>]*\bid="scm-provider"[^>]*>[\s\S]*?<\/select>/.exec(html)[0];
    const reflowed = select
      .replace(
        /<select\b([^>]*)>/,
        (_tag, inside) => `<select\n  ${inside.trim().split(/\s+/).reverse().join('\n  ')}\n>`,
      )
      .replace(
        /<option\b([^>]*)>([^<]*)<\/option>/g,
        '\n  <option\n    $1\n  >\n    $2\n  </option>\n',
      );
    const copy = html.replace(select, reflowed);
    assert.notEqual(copy, html);
    assert.deepEqual(scmProviderOptions(copy), scmProviderOptions(html));
    const fewer = copy.replace(reflowed, reflowed.replace(/<option\b[^>]*>[^<]*<\/option>/, ''));
    assert.notDeepEqual(scmProviderOptions(fewer), scmProviderOptions(html));
  });

  it('Scenario: Given review-source.js PROVIDERS, when compared with the catalog, then it names every source provider and each label is a catalog label of that provider', () => {
    const relative = 'public/review-source.js';
    const names = entries(
      declaration(relative, /const PROVIDERS = \{([^}]*)\}/, 'PROVIDERS'),
      relative,
      'PROVIDERS',
    );
    for (const [id, value] of names) {
      const provider = sourceProvider(catalog, id);
      assert.ok(provider, `${relative}: ${id} is not a catalog source provider`);
      assert.ok(
        [provider.label, provider.shortLabel].includes(strings(value)[0]),
        `${relative}: ${id} is labelled ${value}, not a catalog label`,
      );
    }
    assert.deepEqual(
      names.map(([id]) => id).sort(),
      sourceProviderIds(catalog).sort(),
      `${relative}: PROVIDERS must name every catalog source provider once`,
    );
  });
});

/** Keys of a flat object literal, compared with the catalog model providers as a set without duplicates. */
function assertModelProviderKeys(relative, pattern, what) {
  const ids = entries(declaration(relative, pattern, what), relative, what).map(([id]) => id);
  assert.equal(new Set(ids).size, ids.length, `${relative}: duplicate provider in ${what}`);
  assert.deepEqual(
    [...ids].sort(),
    modelProviderIds(catalog).sort(),
    `${relative}: ${what} must be keyed by exactly the catalog model providers`,
  );
}

describe('Feature: Workbench model provider copies match the integration catalog', () => {
  // The registry's MODEL_PROVIDERS is held to the catalog in model-provider-registry.test.cjs.
  it('Scenario: Given model-discovery MODEL_PROVIDERS, when compared with the catalog, then it lists the model providers in Workbench order', () => {
    assert.deepEqual([...MODEL_PROVIDERS], modelProviderIds(catalog));
  });

  it('Scenario: Given the model-preferences provider gate, when each catalog provider and unknown ones are saved, then exactly the catalog model providers are accepted', () => {
    for (const id of modelProviderIds(catalog))
      assert.doesNotThrow(() => normalizePreferences({ provider: id, models: { [id]: 'm' } }), id);
    for (const id of ['gitlab', 'constructor', 'toString'])
      assert.throws(
        () => normalizePreferences({ provider: id, models: {} }),
        /Choose a valid model provider/,
        id,
      );
  });

  // The app.js copy is compared by value in ui-shell-invariants.test.cjs (the #model-effort options).
  it('Scenario: Given effort.cjs EFFORT_LEVELS, when compared with the catalog, then it is keyed by exactly the model providers', () => {
    assert.deepEqual(Object.keys(EFFORT_LEVELS).sort(), modelProviderIds(catalog).sort());
  });

  it('Scenario: Given the app.js updateProviderDisplay label map, when compared with the catalog, then it is keyed by exactly the model providers', () => {
    assertModelProviderKeys(
      'public/app.js',
      /\$\('stat-provider'\)\.textContent =\s*\{([^}]*)\}/,
      'updateProviderDisplay label map',
    );
  });

  it('Scenario: Given the index.html Settings provider radios, when compared with the catalog, then their values are exactly the model providers', () => {
    const relative = 'public/index.html';
    const values = [
      ...read(relative).matchAll(/<input type="radio" name="provider" value="([^"]*)"/g),
    ].map(match => match[1]);
    assert.equal(new Set(values).size, values.length, `${relative}: duplicate provider radio`);
    assert.deepEqual(
      [...values].sort(),
      modelProviderIds(catalog).sort(),
      `${relative}: the provider radios must be exactly the catalog model providers`,
    );
  });
});

describe('Feature: MCP provider enums match the integration catalog', () => {
  it('Scenario: Given every MCP tool with a provider enum, when tools are listed, then each enum is the source or the model provider list in catalog order', async t => {
    const services = Object.fromEntries(
      [
        'workspaces',
        'sources',
        'twoShellFleet',
        'avitRuns',
        'securityScanner',
        'reviews',
        'conversations',
        'scannerBatch',
        'designInputs',
        'scanImports',
        'runtime',
        'history',
        'integrations',
      ].map(name => [name, {}]),
    );
    const server = createMcpServer({
      store: { sessions: new Map() },
      intelligence: { overview: () => ({ findings: [] }), getFinding: () => null },
      reports: { metadata: value => value, read: () => ({ findings: [] }) },
      ...services,
    });
    const client = new Client({ name: 'catalog-drift', version: '1' });
    const [serverTransport, clientTransport] = InMemoryTransport.createLinkedPair();
    t.after(async () => {
      await client.close();
      await server.close();
    });
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    const sources = sourceProviderIds(catalog);
    const models = modelProviderIds(catalog);
    const found = { sources: [], models: [] };
    for (const tool of (await client.listTools()).tools) {
      const values = tool.inputSchema.properties?.provider?.enum;
      if (!values) continue;
      if (values.includes(models[0])) {
        assert.deepEqual(values, models, tool.name);
        found.models.push(tool.name);
      } else {
        assert.deepEqual(values, sources, tool.name);
        found.sources.push(tool.name);
      }
    }
    assert.ok(found.sources.includes('connect_source'), JSON.stringify(found));
    for (const name of ['start_review', 'start_xshell_scan'])
      assert.ok(found.models.includes(name), `${name}: ${JSON.stringify(found)}`);
  });
});
