'use strict';

/**
 * Feature: what an organization can be connected to, and what may be saved for it
 * (web/lib/organization-data/integration-providers.cjs and settings.cjs): every secret is bound to
 * where it is sent, and nothing unknown gets in. The database's copy of the table is compared in
 * shared-library-org-data-rls.test.cjs.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const { createRecordCodec } = require('../lib/organization-records/codec.cjs');
const {
  ORGANIZATION_PROVIDERS,
  addressFields,
  assertBound,
  boundFields,
  checkedConnection,
  sealBinding,
} = require('../lib/organization-data/integration-providers.cjs');
const { ORGANIZATION_SETTINGS, checkedSetting } = require('../lib/organization-data/settings.cjs');

const jira = change => ({
  ...{ provider: 'jira', kind: 'tracker', name: 'Jira', enabled: true, isDefault: true },
  ...{ baseUrl: 'https://acme.atlassian.net', username: 'bot@example.com' },
  ...{ project: 'SEC', issueType: 'Task' },
  ...change,
});

describe('Feature: the providers of an organization', () => {
  it('Scenario: Given each secret of each provider, when its binding is asked for, then it is a list of the provider’s own fields', () => {
    for (const { id, fields, secrets } of ORGANIZATION_PROVIDERS)
      for (const { name } of secrets) {
        const own = fields.map(field => field.name);
        for (const field of boundFields(id, name)) assert.ok(own.includes(field), `${id} ${field}`);
      }
  });

  it('Scenario: Given a provider, when it is asked where its requests go, then the account it signs in with is not an answer', () => {
    assert.deepEqual(addressFields('jira'), ['baseUrl', 'project']);
    assert.deepEqual(addressFields('bitbucket'), ['organization']);
    assert.deepEqual(addressFields('github-app'), ['baseUrl']);
    assert.deepEqual(addressFields('servicenow'), ['instance']);
    assert.deepEqual(addressFields('openai'), []);
  });

  it('Scenario: Given an unknown provider, secret or name of an object’s own, when its binding is asked for, then it is refused', () => {
    for (const [id, name] of [
      ['unknown', 'token'],
      ['jira', 'password'],
      ['jira', 'constructor'],
      ['__proto__', 'token'],
      ['constructor', 'token'],
      [undefined, 'token'],
    ])
      assert.throws(() => boundFields(id, name), { status: 400 });
  });

  it('Scenario: Given a descriptor with a secret that has no row, or an address its row does not name, when it is checked, then it is refused', () => {
    const provider = (secret, field) => ({
      ...{ id: 'new-service', fields: field ? [field] : [], secrets: [{ name: secret }] },
    });
    assert.throws(() => assertBound(provider('clientSecret')), /bound to nothing/);
    assert.throws(() => assertBound(provider('passphrase')), /bound to nothing/);
    assert.throws(
      () => assertBound(provider('token', { name: 'server', type: 'url' })),
      /not bound to server/,
    );
    assert.throws(() => assertBound(provider('token', { name: 'instance' })), /not bound to/);
    assert.doesNotThrow(() => assertBound(provider('token', { name: 'baseUrl', type: 'url' })));
  });

  it('Scenario: Given a sealed secret, when anything it is bound to is another, then it does not open', () => {
    const codec = createRecordCodec({ key: crypto.randomBytes(32) });
    const fields = { baseUrl: 'https://acme.atlassian.net', project: 'SEC' };
    const row = {
      ...{ organization: 'org_a', integration: 'one', provider: 'jira', name: 'token', fields },
    };
    const sealed = codec.seal('the-token', sealBinding(row));
    assert.equal(codec.open(sealed, sealBinding({ ...row })), 'the-token');
    for (const change of [
      { organization: 'org_b' },
      { integration: 'two' },
      { provider: 'github' },
      { fields: { ...fields, baseUrl: 'https://evil.example' } },
      { fields: { ...fields, project: 'OPS' } },
      { fields: { project: 'SEC' } },
    ])
      assert.throws(() => codec.open(sealed, sealBinding({ ...row, ...change })), /could not/);
    // A field that does not say where the token goes leaves it readable.
    const other = { ...fields, issueType: 'Bug' };
    assert.equal(codec.open(sealed, sealBinding({ ...row, fields: other })), 'the-token');
  });
});

describe('Feature: what the connection form may send for an organization', () => {
  it('Scenario: Given a filled form, when it is checked, then fields and typed secrets are apart and empty ones are left out', () => {
    assert.deepEqual(checkedConnection(jira({ token: 'abc', closeTransitionId: '' })), {
      ...{ provider: 'jira', name: 'Jira', enabled: true, isDefault: true },
      fields: {
        baseUrl: 'https://acme.atlassian.net',
        username: 'bot@example.com',
        project: 'SEC',
        issueType: 'Task',
      },
      secrets: { token: 'abc' },
    });
    const off = checkedConnection(jira({ enabled: false, token: '' }));
    assert.deepEqual([off.isDefault, off.secrets], [false, {}]);
  });

  it('Scenario: Given an unknown provider or field, a Parameter Store reference, another provider’s secret or a bad address, when it is checked, then it is refused', () => {
    for (const form of [
      null,
      {},
      jira({ provider: 'unknown' }),
      jira({ provider: 'servicenow-avit' }),
      jira({ kind: 'scm' }),
      jira({ server: 'https://evil.example' }),
      jira({ tokenParameter: { parameter: '/acme/token' } }),
      jira({ password: 'secret' }),
      jira({ baseUrl: 'http://acme.atlassian.net' }),
      jira({ baseUrl: '' }),
      jira({ name: '' }),
      { provider: 'claude', kind: 'model', name: 'Claude', baseUrl: 'https://u:p@models.example' },
      { provider: 'servicenow', kind: 'records', name: 'S', instance: 'ftp://x', clientId: 'c' },
    ])
      assert.throws(() => checkedConnection(form), { status: 400 }, JSON.stringify(form));
  });
});

describe('Feature: the settings of an organization', () => {
  it('Scenario: Given values that are right, when they are checked, then they are trimmed, lists have each entry once, and empty clears', () => {
    assert.equal(checkedSetting('aws_region', ' eu-central-1 '), 'eu-central-1');
    assert.deepEqual(checkedSetting('allowed_models', ['b', ' a ', 'b', '']), ['b', 'a']);
    for (const { name, type } of ORGANIZATION_SETTINGS)
      for (const empty of [null, type === 'list' ? [] : ''])
        assert.equal(checkedSetting(name, empty), null, name);
  });

  it('Scenario: Given values that are wrong, when they are checked, then each is refused', () => {
    for (const [name, value] of [
      ['unknown', 'x'],
      ['constructor', 'x'],
      ['scan_model', 'two words'],
      ['scan_model', ['a']],
      ['allowed_models', 'a'],
      ['allowed_models', [5]],
      ['allowed_models', Array.from({ length: 101 }, (_, n) => `m${n}`)],
      ['aws_start_url', 'https://evil.example/start'],
      ['aws_account_id', '12'],
      ['aws_role', 'a b'],
      ['sso_url', 'http://sso.example.com'],
      ['sso_url', 'javascript:alert(1)'],
      ['email_domain', 'someone@example.com'],
      ['secret_validation', 'maybe'],
      ['report_footer', 'x'.repeat(501)],
      ['report_footer', 'a\u0000b'],
      ['report_footer', undefined],
    ])
      assert.throws(() => checkedSetting(name, value), { status: 400 }, `${name} ${value}`);
  });
});
