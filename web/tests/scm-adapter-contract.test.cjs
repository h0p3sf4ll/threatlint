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
const OPTIONAL = { defaultBranch: 'function', refresh: 'object', tokenTypes: 'object' };
// The GitHub Enterprise adapters are the GitHub adapter with their own endpoint, parsed by the GitHub host rule.
const REQUIRES = {
  'github-enterprise-cloud': ['./shared.cjs', './github.cjs', '../github-endpoints.cjs'],
  'github-enterprise-server': ['./shared.cjs', './github.cjs', '../github-endpoints.cjs'],
};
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
        `${(REQUIRES[provider] || ['./shared.cjs']).join(', ')} and reaches no network, process, ` +
        'file system or environment itself',
      () => {
        const source = fs.readFileSync(path.join(FOLDER, `${provider}.cjs`), 'utf8');
        assert.deepEqual(
          [...source.matchAll(/require\(\s*['"]([^'"]+)['"]\s*\)/g)].map(match => match[1]),
          REQUIRES[provider] || ['./shared.cjs'],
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

describe('Feature: The adapter contract is written where every pointer says it is', () => {
  const core = () => fs.readFileSync(path.join(FOLDER, '..', 'scm.cjs'), 'utf8');
  /** The block comment that ends on the line just above `const ADAPTERS`, or ''. */
  const contractBlock = source => {
    const end = source.indexOf('*/\nconst ADAPTERS = Object.freeze({');
    const start = end < 0 ? -1 : source.lastIndexOf('/*', end);
    return start < 0 ? '' : source.slice(start, end);
  };

  it(
    'Scenario: Given scm.cjs, when read, then the comment just above the ADAPTERS table names ' +
      'every required and optional adapter member and who owns paging and the budgets',
    () => {
      const block = contractBlock(core());
      assert.match(block, /Contract \(every member is required unless marked optional\)/);
      for (const member of [...Object.keys(REQUIRED), ...Object.keys(OPTIONAL), 'host'])
        assert.match(block, new RegExp(`\\n \\*   (?:[^\\n]*?, )?${member}\\b`), member);
      assert.match(
        block,
        /Ownership: an adapter keeps its own paging state under connection\.paging/,
      );
      assert.match(block, /'api' \(15 s, 4 MiB\)/);
      assert.match(block, /'inventory' \(120 s, 32 MiB\)/);
    },
  );

  it(
    'Scenario: Given the shared helpers and every adapter file, when read, then none restates the ' +
      'contract and each adapter header points at the ADAPTERS table in ../scm.cjs',
    () => {
      const shared = fs.readFileSync(path.join(FOLDER, 'shared.cjs'), 'utf8');
      assert.doesNotMatch(shared, /Contract \(every member/);
      for (const provider of providers) {
        const source = fs.readFileSync(path.join(FOLDER, `${provider}.cjs`), 'utf8');
        const header = source.slice(0, source.indexOf('*/'));
        assert.match(
          header.replace(/\s*\n\s*\*\s*/g, ' '),
          /above the ADAPTERS table in \.\.\/scm\.cjs/,
        );
        assert.doesNotMatch(source, /Contract \(every member/);
      }
    },
  );
});
