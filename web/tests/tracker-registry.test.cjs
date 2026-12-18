'use strict';

/*
 * The Issue-management tracker registry (web/lib/trackers/registry.cjs): one literal entry per adapter,
 * the published PROVIDERS list derived from it, lookups that fail closed, the descriptor rules every
 * entry passes, and the host policies, scope fields and secret bindings each adapter declares.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const registry = require('../lib/trackers/registry.cjs');
const trackers = require('../lib/issue-trackers.cjs');
const {
  DESTINATION_FIELDS,
  CURSOR_SCOPE_FIELDS,
  SECRET_BINDING,
  SECRET_COLUMNS,
} = require('../lib/integration-management.cjs');

const IDS = [
  'servicenow-avit',
  'jira',
  'azure-boards',
  'github-issues',
  'github',
  'github-enterprise-cloud',
  'github-enterprise-server',
  'github-app',
  'azure-devops',
  'gitlab',
  'bitbucket',
  'bitbucket-server',
  'defectdojo',
];
const REFUSED = { status: 400, message: 'Choose a supported connection type and provider' };
/**
 * One URL each credential family really calls; each family's policy must refuse the others'. The
 * DefectDojo policy is asked with its saved connection (it allows nothing without one); every other
 * policy is asked without one, as a cloud row is.
 */
const FAMILY_SAMPLES = {
  atlassian: 'https://example.atlassian.net/rest/api/3/myself',
  github: 'https://api.github.com/user',
  azure: 'https://dev.azure.com/example/_apis/projects',
  gitlab: 'https://gitlab.com/api/v4/user',
  bitbucket: 'https://api.bitbucket.org/2.0/user',
  defectdojo: 'https://defectdojo.example.test/api/v2/findings/',
};
const DOJO = Object.freeze({ baseUrl: 'https://defectdojo.example.test' });
const sampleConnection = id => (id === 'defectdojo' ? DOJO : undefined);
const OUTSIDE_EVERY_POLICY = [
  'https://evil.example/',
  'http://example.atlassian.net/rest',
  'http://api.github.com/user',
  'http://dev.azure.com/example',
  'https://api.github.com:8443/user',
  'https://user:pass@dev.azure.com/example',
  'https://example.atlassian.net.evil.example/',
  'https://github.com/example',
  'https://example.service-now.com/api',
  'http://defectdojo.example.test/api/v2/findings/',
  'https://user:pass@defectdojo.example.test/api/v2/findings/',
  'https://defectdojo.example.test.evil.example/api/v2/findings/',
  'https://api.github.com./user',
  'https://example.servicenowservices.com/api',
  'https://defectdojo.example.test:8443/api/v2/findings/',
  'https://defectdojo.example.test/admin/',
];

function frozenDeep(value, seen = new Set()) {
  if (value === null || typeof value !== 'object' || seen.has(value)) return true;
  seen.add(value);
  return Object.isFrozen(value) && Object.values(value).every(item => frozenDeep(item, seen));
}

describe('Feature: Tracker registry', () => {
  it('Scenario: Given the registry, when its ids are listed, then they are exactly the thirteen adapters in published order and PROVIDERS is derived from them', () => {
    assert.deepEqual(
      Object.keys(registry.ADAPTERS),
      IDS,
      'A new tracker adds its id to IDS in this file, in ADAPTERS order',
    );
    assert.deepEqual(
      registry.PROVIDERS.map(item => item.id),
      IDS,
    );
    assert.equal(trackers.PROVIDERS, registry.PROVIDERS);
    for (const id of IDS) {
      const adapter = registry.ADAPTERS[id];
      assert.equal(adapter.id, id);
      assert.equal(adapter.descriptor.id, id);
      assert.equal(adapter.kind, adapter.descriptor.kind);
      assert.equal(registry.PROVIDERS[IDS.indexOf(id)], adapter.descriptor);
    }
  });

  it('Scenario: Given the registry table and every adapter, when a property is assigned or added, then strict mode throws because everything is frozen', () => {
    assert.equal(Object.getPrototypeOf(registry.ADAPTERS), null);
    assert.equal(Object.isFrozen(registry.ADAPTERS), true);
    assert.equal(Object.isFrozen(registry.PROVIDERS), true);
    for (const id of IDS) {
      const adapter = registry.ADAPTERS[id];
      assert.equal(frozenDeep(adapter), true, id);
      assert.throws(() => {
        adapter.id = 'other';
      }, TypeError);
      assert.throws(() => {
        adapter.descriptor.fields.push({});
      }, TypeError);
    }
  });

  it('Scenario: Given a connection whose provider is unknown, misspelled, a prototype key or not a string, when adapterFor runs, then it throws 400 Choose a supported connection type and provider', () => {
    for (const provider of [
      'gitlab-issues',
      'Jira',
      'github-issue',
      '__proto__',
      'constructor',
      'toString',
      'hasOwnProperty',
      7,
      null,
      undefined,
    ])
      assert.throws(
        () => registry.adapterFor({ provider, kind: 'tracker' }, 'getIssue'),
        REFUSED,
        String(provider),
      );
    assert.throws(() => registry.adapterFor(null, 'getIssue'), REFUSED);
    assert.throws(() => registry.adapterFor(undefined, 'getIssue'), REFUSED);
  });

  it('Scenario: Given provider jira with kind scm or github with kind tracker, when adapterFor runs, then it throws the same refusal', () => {
    assert.throws(
      () => registry.adapterFor({ provider: 'jira', kind: 'scm' }, 'testConnection'),
      REFUSED,
    );
    assert.throws(
      () => registry.adapterFor({ provider: 'github', kind: 'tracker' }, 'testConnection'),
      REFUSED,
    );
  });

  it('Scenario: Given isPullOnly and descriptorFor, when asked for known, unknown and prototype ids, then they answer without throwing', () => {
    assert.equal(registry.isPullOnly('servicenow-avit'), true);
    for (const id of IDS.slice(1)) assert.equal(registry.isPullOnly(id), false, id);
    for (const id of ['unknown', '__proto__', 'constructor', 7, undefined]) {
      assert.equal(registry.isPullOnly(id), false, String(id));
      assert.equal(registry.descriptorFor(id), undefined, String(id));
    }
    assert.equal(registry.descriptorFor('jira'), registry.ADAPTERS.jira.descriptor);
  });

  const base = { id: 'sample', kind: 'scm', label: 'Sample', fields: [] };
  const select = {
    name: 'signIn',
    label: 'Sign-in type',
    type: 'select',
    default: 'pat',
    options: [{ value: 'pat', label: 'PAT' }],
  };
  for (const [name, descriptor, reason] of [
    [
      'a select default outside its options',
      { fields: [{ ...select, default: 'other' }] },
      /default outside its options/,
    ],
    ['a select without options', { fields: [{ ...select, options: [] }] }, /1-10 unique options/],
    [
      'repeated select options',
      { fields: [{ ...select, options: [select.options[0], select.options[0]] }] },
      /1-10 unique options/,
    ],
    [
      'a showWhen naming a later select',
      {
        fields: [
          { name: 'username', label: 'User', showWhen: { field: 'signIn', equals: 'pat' } },
          select,
        ],
      },
      /unknown select value/,
    ],
    [
      'a showWhen naming a value the select lacks',
      {
        fields: [select],
        secrets: [{ name: 'token', showWhen: { field: 'signIn', equals: 'x' } }],
      },
      /unknown select value/,
    ],
    ['a secret without a column', { secrets: [{ name: 'apiKey' }] }, /has no column/],
    [
      'a field named like a secret',
      { fields: [{ name: 'password', label: 'Password' }] },
      /collides/,
    ],
    ['a field named like a row key', { fields: [{ name: 'id', label: 'Id' }] }, /collides/],
  ])
    it(`Scenario: Given a descriptor with ${name}, when it is registered, then it is refused`, () => {
      assert.throws(
        () => registry.registered({ id: 'sample', descriptor: { ...base, ...descriptor } }),
        reason,
      );
    });
});

describe('Feature: Scope fields stay inside the literal lists', () => {
  it('Scenario: Given every adapter, when its scopeFields are compared, then each is bound into the pull-cursor scope and locked on connections with ticket history', () => {
    for (const id of IDS) {
      const adapter = registry.ADAPTERS[id];
      assert.ok(Array.isArray(adapter.scopeFields), id);
      for (const field of adapter.scopeFields) {
        assert.ok(
          CURSOR_SCOPE_FIELDS.includes(field),
          `${id}.${field}: add it to CURSOR_SCOPE_FIELDS in web/lib/integration-management.cjs`,
        );
        // ServiceNow rows are never edited by upsert: their id is a hash of the instance.
        if (!adapter.descriptor.credentialSource)
          assert.ok(
            DESTINATION_FIELDS.includes(field),
            `${id}.${field}: add it to DESTINATION_FIELDS in web/lib/integration-management.cjs`,
          );
      }
    }
  });

  it('Scenario: Given every adapter whose rows hold saved secrets, when its scopeFields are compared, then each is bound into every secret it may hold, and the lists are literal', () => {
    assert.deepEqual(SECRET_COLUMNS, {
      token: 'encryptedToken',
      password: 'encryptedPassword',
      privateKey: 'encryptedPrivateKey',
    });
    assert.deepEqual(SECRET_BINDING, {
      token: ['baseUrl', 'project', 'repository', 'organization', 'signIn', 'email', 'test'],
      password: ['baseUrl', 'organization', 'signIn', 'username', 'tenantId', 'clientId'],
      privateKey: ['baseUrl', 'appId'],
    });
    assert.equal(frozenDeep(SECRET_BINDING), true);
    for (const id of IDS) {
      const adapter = registry.ADAPTERS[id];
      if (adapter.descriptor.credentialSource) continue;
      for (const { name } of adapter.descriptor.secrets)
        for (const field of adapter.scopeFields)
          assert.ok(
            SECRET_BINDING[name].includes(field),
            `${id}.${field}: add it to SECRET_BINDING.${name} in web/lib/integration-management.cjs`,
          );
    }
  });
});

describe('Feature: Static host policy per credential family', () => {
  it('Scenario: Given the host policies, when each family sample is checked, then only adapters of that family accept it and families never overlap', () => {
    for (const id of IDS) {
      const { hosts } = registry.ADAPTERS[id];
      assert.equal(typeof hosts.family, 'string', id);
      assert.equal(typeof hosts.allows, 'function', id);
      for (const [family, sample] of Object.entries(FAMILY_SAMPLES))
        assert.equal(
          hosts.allows(new URL(sample), sampleConnection(id)),
          family === hosts.family,
          `${id} (${hosts.family}) on ${family}`,
        );
    }
    const families = new Map();
    for (const id of IDS) {
      const { family } = registry.ADAPTERS[id].hosts;
      families.set(family, [...(families.get(family) || []), id]);
    }
    assert.deepEqual(
      Object.fromEntries(families),
      {
        servicenow: ['servicenow-avit'],
        atlassian: ['jira'],
        azure: ['azure-boards', 'azure-devops'],
        github: ['github-issues', 'github', 'github-enterprise-cloud', 'github-app'],
        custom: ['github-enterprise-server', 'bitbucket-server'],
        gitlab: ['gitlab'],
        bitbucket: ['bitbucket'],
        defectdojo: ['defectdojo'],
      },
      'A new tracker adds itself to its family in this map',
    );
  });

  for (const [id, connection, own] of [
    [
      'github-enterprise-server',
      { baseUrl: 'https://git.example.com' },
      'https://git.example.com/api/v3/user',
    ],
    [
      'bitbucket-server',
      { baseUrl: 'https://bitbucket.example.com' },
      'https://bitbucket.example.com/rest/api/1.0/repos',
    ],
  ])
    it(`Scenario: Given the ${id} policy, when it is checked without and with its connection, then it allows nothing without one and only its own server with one`, () => {
      const { hosts } = registry.ADAPTERS[id];
      for (const sample of [...Object.values(FAMILY_SAMPLES), own])
        assert.equal(
          hosts.allows(new URL(sample)),
          false,
          `${id} without a connection on ${sample}`,
        );
      assert.equal(hosts.allows(new URL(own), connection), true);
      for (const sample of Object.values(FAMILY_SAMPLES))
        assert.equal(hosts.allows(new URL(sample), connection), false, `${id} on ${sample}`);
    });

  it('Scenario: Given every host policy, when a URL with plain HTTP, a port, userinfo or a look-alike host is checked, then it is refused', () => {
    for (const id of IDS)
      for (const url of OUTSIDE_EVERY_POLICY)
        assert.equal(
          registry.ADAPTERS[id].hosts.allows(new URL(url), sampleConnection(id)),
          false,
          `${id} on ${url}`,
        );
  });

  it('Scenario: Given the self-hosted DefectDojo policy, when it is asked without a connection or with a stored base URL outside the save rules, then it allows nothing', () => {
    const { allows } = registry.ADAPTERS.defectdojo.hosts;
    const sample = new URL(FAMILY_SAMPLES.defectdojo);
    for (const connection of [
      undefined,
      {},
      { baseUrl: 'http://defectdojo.example.test' },
      { baseUrl: 'https://defectdojo.example.test/' },
      { baseUrl: 'https://user:pass@defectdojo.example.test' },
    ])
      assert.equal(allows(sample, connection), false, JSON.stringify(connection));
    // A base URL that is another family's host with a trailing dot, or a loopback, link-local or
    // unspecified address, is refused even for requests under itself (private ones: tracker-transport).
    for (const base of [
      'https://api.github.com.',
      'https://example.servicenowservices.com',
      'https://127.0.0.1',
      'https://[::1]',
      'https://169.254.169.254',
      'https://[::]',
    ])
      assert.equal(allows(new URL(base + '/api/v2/findings/'), { baseUrl: base }), false, base);
  });
});
