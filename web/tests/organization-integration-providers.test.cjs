'use strict';

/**
 * Feature: what an organization can be connected to, and what may be saved for it
 * (web/lib/organization-data/integration-providers.cjs), and how a model service runs its model
 * (model-services.cjs): every secret is bound to where it is sent, and nothing unknown gets in. The
 * database's copy of the table is compared in shared-library-org-model-rls.test.cjs.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const { HttpError } = require('../lib/http.cjs');
const { createRecordCodec } = require('../lib/organization-records/codec.cjs');
const {
  ORGANIZATION_PROVIDERS,
  addressFields,
  assertBound,
  boundFields,
  checkedConnection,
  sealBinding,
} = require('../lib/organization-data/integration-providers.cjs');
const { MODEL_FIELDS, modelSettings } = require('../lib/organization-data/model-services.cjs');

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
    assert.deepEqual(addressFields('foundry'), ['resource']);
  });

  it('Scenario: Given each model service, when its fields are read, then it has a model and an effort, and its key is not bound to them', () => {
    for (const { id, kind, fields } of ORGANIZATION_PROVIDERS) {
      const own = fields.map(({ name }) => name).filter(name => MODEL_FIELDS.includes(name));
      const expected = id === 'foundry' ? ['family', 'model', 'effort'] : ['model', 'effort'];
      assert.deepEqual(own, kind === 'model' ? expected : [], id);
      if (kind === 'model')
        assert.ok(!boundFields(id, 'apiKey').some(name => MODEL_FIELDS.includes(name)), id);
    }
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

describe('Feature: the model of a model service', () => {
  const service = (provider, change) => ({ provider, kind: 'model', name: 'Models', ...change });
  const bedrock = (model, region = 'us-east-2') => service('bedrock', { region, model });
  const foundry = (family, model = 'my-deployment') =>
    service('foundry', { resource: 'acme', family, model });
  const MANTLE = 'https://bedrock-mantle.us-east-2.api.aws';
  const RUNTIME = 'https://bedrock-runtime.us-east-2.amazonaws.com/anthropic';

  for (const [what, form, route, baseUrl] of [
    ['Anthropic', service('claude', { model: 'm' }), 'claude', 'https://api.anthropic.com'],
    [
      'an Anthropic gateway',
      service('claude', { model: 'm', baseUrl: 'https://models.example/v1' }),
      ...['claude', 'https://models.example/v1'],
    ],
    ['Claude on Bedrock', bedrock('us.anthropic.claude-opus-5-6-v1'), 'bedrock', RUNTIME],
    [
      'a Bedrock inference profile',
      bedrock('arn:aws:bedrock:us-east-2:123456789012:application-inference-profile/abc'),
      ...['bedrock', RUNTIME],
    ],
    ['another Bedrock model', bedrock('mistral.large-3'), 'bedrock-models', `${MANTLE}/v1`],
    [
      'Daybreak Blue on Bedrock',
      bedrock('openai.gpt-daybreak-blue-5.6-sol'),
      ...['daybreak-bedrock', `${MANTLE}/openai/v1`],
    ],
    [
      'a Claude deployment',
      foundry('claude'),
      ...['foundry-claude', 'https://acme.services.ai.azure.com/anthropic'],
    ],
    [
      'another deployment',
      foundry('other'),
      ...['foundry', 'https://acme.services.ai.azure.com/openai/v1'],
    ],
    ['OpenAI', service('openai', { model: 'gpt-6-sol' }), 'openai', 'https://api.openai.com/v1'],
    [
      'Gemini',
      service('gemini', { model: 'gemini-3-pro' }),
      ...['gemini', 'https://generativelanguage.googleapis.com/v1beta/openai'],
    ],
    ['Grok', service('grok', { model: 'grok-5' }), 'grok', 'https://api.grok.com/v1'],
  ])
    it(`Scenario: Given ${what}, when it is saved and run, then it takes the route ${route} with its own key and address, whatever this computer has`, t => {
      const others = {
        ...{ ANTHROPIC_BASE_URL: 'https://personal.example', ANTHROPIC_API_KEY: 'personal' },
        ...{ AWS_REGION: 'eu-west-1', AWS_BEARER_TOKEN_BEDROCK: 'personal' },
        ...{ AZURE_FOUNDRY_RESOURCE: 'personal', AZURE_FOUNDRY_API_KEY: 'personal' },
        ...{ OPENAI_API_KEY: 'personal', GEMINI_API_KEY: 'personal', XAI_API_KEY: 'personal' },
      };
      for (const [name, value] of Object.entries(others)) {
        const before = process.env[name];
        process.env[name] = value;
        t.after(() => {
          if (before === undefined) delete process.env[name];
          else process.env[name] = before;
        });
      }
      const { provider, fields } = checkedConnection({ ...form, effort: 'high' });
      const run = modelSettings({ provider, ...fields, apiKey: 'theirs' }, 'review');
      assert.deepEqual(
        [run.provider, run.key, run.baseUrl, run.model, run.effort, run.bearer],
        [route, 'theirs', baseUrl, form.model, 'high', false],
      );
      for (const [name, missing] of [
        ['apiKey', { apiKey: '' }],
        ['model', { model: '' }],
        ...(fields.region ? [['region', { region: '' }]] : []),
        ...(fields.resource ? [['resource', { resource: '' }]] : []),
      ])
        assert.throws(
          () => modelSettings({ provider, ...fields, apiKey: 'theirs', ...missing }, 'review'),
          HttpError,
          name,
        );
    });

  it('Scenario: Given a model, effort or deployment that could not run, when the form is checked, then it is refused, and a connection without a model is not', () => {
    for (const [form, message] of [
      [bedrock('openai.gpt-daybreak-blue-5.6-sol', 'us-east-1'), /available in us-east-2/],
      [bedrock('openai.gpt-daybreak-other'), /Daybreak Blue Bedrock model/],
      [bedrock('mistral.large-3', 'cn-north-1'), /not offered in the China regions/],
      [foundry(''), /whether the Microsoft Foundry deployment is a Claude model/],
      [foundry('gpt'), /kind of model/],
      [{ ...foundry('other'), effort: 'max' }, /supported effort level/],
      [service('gemini', { model: 'gemini-3-pro', effort: 'max' }), /effort/],
      [service('openai', { effort: 'high' }), /Choose a model before its effort/],
      [service('openai', { model: 'x'.repeat(201) }), /valid Model/],
      [service('openai', { model: 'a\u0000b' }), /valid Model/],
      [service('openai', { model: 'm', family: 'claude' }), /no such field/],
    ])
      assert.throws(() => checkedConnection(form), { status: 400, message }, JSON.stringify(form));
    for (const { id } of ORGANIZATION_PROVIDERS.filter(({ kind }) => kind === 'model'))
      assert.doesNotThrow(() =>
        checkedConnection(
          service(id, {
            ...(id === 'bedrock' ? { region: 'us-east-1' } : {}),
            ...(id === 'foundry' ? { resource: 'acme' } : {}),
          }),
        ),
      );
  });
});
