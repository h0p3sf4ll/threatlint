'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { SOURCE_MANAGER_CAPABILITIES } = require('../lib/scm.cjs');

// The adapter contract is written above the ADAPTERS table in web/lib/scm.cjs. These checks are a lint on its
// shape; the security controls are the core's request scoping and owned-origin guard, proven by the
// conformance suite.
const FOLDER = path.join(__dirname, '..', 'lib', 'scm-providers');
const REQUIRED = {
  id: 'string',
  blankOptional: 'boolean',
  acceptsEmail: 'boolean',
  organization: 'function',
  endpoint: 'function',
  apiScope: 'function',
  accept: 'string',
  extraHeaders: 'object',
  apiAuthorization: 'function',
  gitAuthorization: 'function',
  normalize: 'function',
  connect: 'function',
  repositoryPaging: 'string',
  repositoryPage: 'function',
  branchPaging: 'string',
  branchPage: 'function',
  confirmBranch: 'function',
  collectorFields: 'function',
  inventoryBudget: 'boolean',
};
const OPTIONAL = { defaultBranch: 'function', refresh: 'object' };
const providers = Object.keys(SOURCE_MANAGER_CAPABILITIES.providers);
const adapterFiles = () =>
  fs
    .readdirSync(FOLDER)
    .filter(name => name.endsWith('.cjs') && name !== 'shared.cjs')
    .map(name => name.replace(/\.cjs$/, ''))
    .sort();

describe('Feature: Each source provider is one adapter file with the documented shape', () => {
  it(
    'Scenario: Given the adapter folder, when listed, then it holds exactly one file per provider ' +
      'in the capability table',
    () => {
      assert.deepEqual(adapterFiles(), [...providers].sort());
    },
  );

  for (const provider of providers) {
    it(
      `Scenario: Given the ${provider} adapter, when loaded, then it is frozen, its id is its ` +
        'provider and it has every required member with its documented kind and no other',
      () => {
        const adapter = require(path.join(FOLDER, `${provider}.cjs`));
        assert.equal(Object.isFrozen(adapter), true);
        assert.equal(adapter.id, provider);
        for (const [member, kind] of Object.entries(REQUIRED))
          assert.equal(typeof adapter[member], kind, `${provider}.${member}`);
        assert.ok(adapter.host === null || typeof adapter.host === 'string');
        for (const [member, kind] of Object.entries(OPTIONAL))
          if (member in adapter) assert.equal(typeof adapter[member], kind);
        assert.deepEqual(
          Object.keys(adapter).filter(key => !(key in REQUIRED) && !(key in OPTIONAL)),
          ['host'],
        );
        assert.ok(['pages', 'traversal'].includes(adapter.repositoryPaging));
        assert.ok(['direct', 'chained'].includes(adapter.branchPaging));
      },
    );

    it(
      `Scenario: Given the ${provider} adapter source, when scanned, then it requires only ` +
        './shared.cjs and reaches no network, process, file system or environment itself',
      () => {
        const source = fs.readFileSync(path.join(FOLDER, `${provider}.cjs`), 'utf8');
        assert.deepEqual(
          [...source.matchAll(/require\(\s*['"]([^'"]+)['"]\s*\)/g)].map(match => match[1]),
          ['./shared.cjs'],
        );
        for (const forbidden of [/\bprocess\./, /\bfetch\s*\(/, /\bimport\s*\(/, /\beval\s*\(/])
          assert.equal(forbidden.test(source), false, `${provider}: ${forbidden}`);
        // The only absolute URLs an adapter spells are its own fixed origins.
        const capability = SOURCE_MANAGER_CAPABILITIES.providers[provider];
        const own = new Set([capability.apiOrigin, capability.gitOrigin].filter(Boolean));
        for (const [literal] of source.matchAll(/https?:\/\/[A-Za-z0-9.-]+/g))
          assert.equal(own.has(literal), true, `${provider} spells ${literal}`);
      },
    );
  }
});
