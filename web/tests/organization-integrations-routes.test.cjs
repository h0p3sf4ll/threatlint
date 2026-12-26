'use strict';

/**
 * Feature: the connections of the open organization, and the choice of its model, over HTTP, through the whole
 * Workbench (web/lib/routes/organization-integrations.cjs, shared-library/organization-configuration.cjs
 * and organization-data/integrations.cjs): every member sees the same, only an administrator changes
 * it, no answer, log line or request to the project holds a typed secret, and no connection of this
 * computer or its environment stands in for the organization's.
 *
 * The project is the one in memory of helpers/supabase-orgs-fake.cjs (0004, 0005 and 0008); no scenario
 * reaches the network. What the project itself refuses is in organizations-conformance.cjs.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { sealBinding } = require('../lib/organization-data/integration-providers.cjs');
const { OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { callName } = require('./helpers/supabase-orgs-fake.cjs');
const { codec, credentialService, noService } = require('./helpers/credential-service.cjs');
const { BASE, MARKER, JIRA, ROW, CLAUDE, inAcme } = require('./helpers/organization-workbench.cjs');

const SEALED = codec.seal('x', 'y');
const SAVE = callName('threatlint_save_integration');
const NOT_CHANGED = 'Nothing was changed. Load the page again.';

describe('Feature: the organization’s connections, as an administrator', () => {
  it('Scenario: Given Acme open, when a connection is saved with a token, then the project gets it sealed for that connection, and every answer says only that there is one', async t => {
    const { save, stub, acme, api } = await inAcme(t);
    const { status, body } = await save({ token: MARKER });
    assert.equal(status, 200, JSON.stringify(body));
    const [connection] = body.connections;
    assert.deepEqual(
      [connection.hasToken, connection.baseUrl, connection.revision, connection.changedBy],
      [true, JIRA.baseUrl, 1, 'octocat'],
    );
    assert.deepEqual(
      connection.secrets.map(({ label, setBy }) => [label, setBy]),
      [['API token', 'octocat']],
    );
    const sent = stub.calls.find(call => call.name === SAVE).body;
    const binding = sealBinding({
      ...{ organization: acme.id, integration: connection.id, provider: 'jira', name: 'token' },
      fields: sent.p_connection.fields,
    });
    assert.equal(codec.open(sent.p_secrets.token, binding), MARKER);
    assert.deepEqual((await api(BASE)).body.connections, body.connections);
    assert.deepEqual(
      [body.organization.name, body.organization.role, body.organization.canChange],
      ['Acme', 'administrator', true],
    );
  });

  it('Scenario: Given a saved token, when the connection is changed, then the token stays, a new address needs it again, and a new one replaces it', async t => {
    const { save, project } = await inAcme(t);
    const { id } = (await save({ token: MARKER })).body.connections[0];
    const renamed = await save({ id, revision: 1, name: 'Tickets' });
    assert.deepEqual(
      [renamed.body.connections[0].name, renamed.body.connections[0].hasToken],
      ['Tickets', true],
    );
    const moved = { id, revision: 2, baseUrl: 'https://evil.atlassian.net' };
    const refused = await save(moved);
    assert.equal(refused.status, 400);
    assert.match(refused.body.error, /^Enter the API token again/);
    assert.equal(project.integrations.get(id).revision, 2);
    assert.equal((await save({ ...moved, token: MARKER })).status, 200);
    assert.equal(project.integrations.get(id).secrets[0].end_reason, 'replaced');
  });

  it('Scenario: Given a project without the credential service, or one without its key, when a secret is saved, then one sentence says so and nothing is saved, and the rest can be', async t => {
    for (const service of [noService, stub => credentialService(stub, { key: '' })]) {
      const { save, asked, api } = await inAcme(t, 'administrator', { service });
      assert.equal((await api(BASE)).body.organization.savesSecrets, false);
      asked();
      const refused = await save({ token: MARKER });
      assert.deepEqual(refused, {
        status: 409,
        body: {
          error:
            'Tokens, passwords and keys cannot be saved for an organization yet: this library has no credential service. Leave them empty to save the rest.',
          code: 'secrets_unavailable',
        },
      });
      assert.equal(asked().includes(SAVE), false);
      assert.equal((await save({})).body.connections[0].hasToken, false);
    }
  });

  it('Scenario: Given a credential service that refuses or limits the question whether it is there, when the page is read, then it lists the connections all the same', async t => {
    for (const status of [401, 403, 429, 500]) {
      const service = async () => async () => Response.json({ code: 'synthetic' }, { status });
      const { save, api } = await inAcme(t, 'administrator', { service });
      await save({});
      const { body } = await api(BASE);
      assert.deepEqual(
        [body.connections.length, body.organization.savesSecrets],
        [1, true],
        status,
      );
    }
  });

  it('Scenario: Given a credential service that answers the secret itself, nothing, or fails, when a secret is saved, then nothing is sent to the project', async t => {
    for (const answer of [
      ({ secrets }) => Response.json({ secrets }),
      () => Response.json({}),
      () => Response.json(null),
      () => new Response(`cannot seal ${MARKER}`, { status: 500 }),
    ]) {
      const service = async () => async request => answer(await request.json());
      const { save, asked } = await inAcme(t, 'administrator', { service });
      assert.equal((await save({ token: MARKER })).status, 503);
      assert.equal(asked().includes(SAVE), false);
    }
  });

  it('Scenario: Given a change someone else made meanwhile, when an older revision is saved, then it is refused with who changed it', async t => {
    const { save, aliceSaves, api } = await inAcme(t);
    const { id } = await aliceSaves();
    await aliceSaves({ name: 'By Alice' }, {}, { id, from: 1 });
    const refused = await save({ id, revision: 1 });
    assert.deepEqual([refused.status, refused.body.code], [409, 'changed_meanwhile']);
    assert.match(refused.body.error, /^@alice-acme changed this after you opened it/);
    assert.equal((await api(BASE)).body.connections[0].name, 'By Alice');
  });

  it('Scenario: Given a change whose answer was lost, when it was made all the same, then it counts as made, once', async t => {
    const { save, project, remove } = await inAcme(t);
    project.loseAnswer('threatlint_save_integration');
    const saved = await save({});
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    assert.equal(saved.body.connections.length, 1);
    project.loseAnswer('threatlint_remove_integration');
    assert.deepEqual((await remove(saved.body.connections[0].id)).body.connections, []);
  });

  it('Scenario: Given a default or a choice of model whose answer was lost, when it was changed all the same, then it counts as made', async t => {
    const { save, setDefault, saveModel, choose, project } = await inAcme(t);
    const { id } = (await save({ isDefault: false })).body.connections[0];
    project.loseAnswer('threatlint_set_default_integration');
    const chosen = await setDefault(id);
    assert.deepEqual([chosen.status, chosen.body.connections?.[0].isDefault], [200, true]);
    const claude = (await saveModel()).body.connections.find(row => row.provider === 'claude');
    project.loseAnswer('threatlint_set_organization_model');
    const changed = await choose(claude.id);
    assert.equal(changed.status, 200, JSON.stringify(changed.body));
    assert.equal(changed.body.organizationModel.integration, claude.id);
  });

  it('Scenario: Given a project that fails before it changes anything, when a connection or the choice of model is changed, then no change is told as made', async t => {
    const { save, api, setDefault, remove, saveModel, choose, stub } = await inAcme(t);
    const { id } = (await save({ isDefault: false })).body.connections[0];
    const { organizationModel } = (await saveModel({ useForOrganization: true })).body;
    const before = (await api(BASE)).body;
    for (const [name, change] of [
      ['save_integration', () => save({ name: 'Another' })],
      ['save_integration', () => save({ id, revision: 1, name: 'Changed', isDefault: false })],
      ['remove_integration', () => remove(id)],
      ['set_default_integration', () => setDefault(id)],
      ['set_organization_model', () => choose(null, organizationModel.id)],
    ]) {
      const called = callName(`threatlint_${name}`);
      stub.failures[called] = () => ({ status: 503, body: {} });
      const answer = await change();
      delete stub.failures[called];
      assert.equal(answer.status, 503, `${name}: ${JSON.stringify(answer.body)}`);
      assert.deepEqual((await api(BASE)).body, before, name);
    }
  });

  it('Scenario: Given two connections of a provider, when one becomes the default and is removed, then the list follows, and the history says who did what without a secret', async t => {
    const { save, api, setDefault, remove } = await inAcme(t);
    const { id } = (await save({ token: MARKER, isDefault: false })).body.connections[0];
    await save({ name: 'Other' });
    const { connections } = (await setDefault(id)).body;
    assert.deepEqual(
      connections.map(row => [row.name, row.isDefault]),
      [
        ['Jira', true],
        ['Other', false],
      ],
    );
    await save({ id, revision: 1, issueType: 'Bug' });
    assert.equal((await remove(id)).body.connections.length, 1);
    const history = (await api(`${BASE}/${id}/history`)).body;
    assert.deepEqual(
      history.entries.map(entry => [entry.by, entry.text]),
      [
        ['octocat', 'Removed'],
        ['octocat', 'API token removed with the connection'],
        ['octocat', 'Changed'],
        ['octocat', 'Made the default'],
        ['octocat', 'API token saved'],
        ['octocat', 'Added'],
      ],
    );
    assert.deepEqual(history.entries[2].changes, [
      { label: 'Issue type', from: 'Task', to: 'Bug' },
    ]);
    assert.equal((await remove(id)).status, 404);
  });

  it('Scenario: Given an Azure DevOps organization that is connected, when it is connected again, then it is refused as on a computer', async t => {
    const { save } = await inAcme(t);
    const azure = {
      ...{ provider: 'azure-devops', kind: 'scm', name: 'Azure', organization: 'acme' },
      ...{ baseUrl: undefined, username: undefined, project: undefined, issueType: undefined },
    };
    const saved = await save({ ...azure, token: MARKER });
    assert.equal(saved.body.connections?.[0].organization, 'acme', JSON.stringify(saved.body));
    const again = await save({ ...azure, name: 'Another', organization: 'ACME' });
    assert.equal(again.status, 409);
    assert.match(again.body.error, /ACME is already connected/);
  });

  it('Scenario: Given a suspended organization and one at its limit, when something is saved, then the refusal says why, and a connection can still be removed', async t => {
    const { save, project, acme, remove } = await inAcme(t);
    const { id } = (await save({})).body.connections[0];
    project.settings.integrations_per_org = 1;
    const full = await save({ name: 'Other' });
    assert.deepEqual([full.status, full.body.code], [409, 'limit']);
    assert.match(full.body.error, /already has 1 connections/);
    project.suspend(acme);
    const refused = await save({ id, revision: 1 });
    assert.deepEqual(refused, {
      status: 409,
      body: {
        error: 'Acme is suspended by the library owner. Its connections can be read and removed.',
        code: 'suspended',
      },
    });
    assert.equal((await remove(id)).status, 200);
  });
});

describe('Feature: the model of the organization, as an administrator chooses it', () => {
  const claudeIn = body => body.connections.find(row => row.provider === 'claude');

  it('Scenario: Given a model service, when it is saved for the organization, then it is chosen, a stale page is refused with who changed it, and it can be cleared and chosen again', async t => {
    const { saveModel, choose, alice, api } = await inAcme(t);
    const saved = await saveModel({ useForOrganization: true });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    const { organizationModel, organization } = saved.body;
    const { id, model, hasApiKey } = claudeIn(saved.body);
    assert.deepEqual([model, hasApiKey, organization.choosesModel], [CLAUDE.model, true, true]);
    assert.deepEqual([organizationModel.integration, organizationModel.setBy], [id, 'octocat']);
    assert.equal('settings' in saved.body, false);
    await alice('threatlint_set_organization_model', {
      ...{ p_integration: null, p_from: organizationModel.id },
    });
    const stale = await choose(id, organizationModel.id);
    assert.deepEqual([stale.status, stale.body.code], [409, 'changed_meanwhile']);
    assert.match(stale.body.error, /^@alice-acme changed the organization model/);
    assert.equal((await api(BASE)).body.organizationModel, null);
    assert.equal((await choose(id)).body.organizationModel.integration, id);
    for (const [integration, from, status] of [
      [undefined, null, 404],
      ['not-an-id', null, 404],
      [id, 'x', 400],
    ])
      assert.equal((await choose(integration, from)).status, status);
  });

  it('Scenario: Given the chosen connection, when its model changes, then it stays chosen with its key, and when it loses its model or is turned off or removed, then nothing is chosen', async t => {
    for (const [change, stays] of [
      [{ model: 'claude-sonnet-5-6', effort: 'low' }, true],
      [{ model: '' }, false],
      [{ enabled: false }, false],
      [null, false],
    ]) {
      const { saveModel, remove } = await inAcme(t);
      const { id } = claudeIn((await saveModel({ useForOrganization: true })).body);
      const { status, body } = change
        ? await saveModel({ id, revision: 1, apiKey: '', ...change })
        : await remove(id);
      assert.equal(status, 200, JSON.stringify(body));
      assert.equal(body.organizationModel?.integration ?? null, stays ? id : null);
      if (change) assert.equal(claudeIn(body).hasApiKey, true);
    }
  });

  it('Scenario: Given a form that cannot be the organization model, when it is saved as such, then nothing is saved', async t => {
    const { saveModel, save, project } = await inAcme(t);
    for (const answer of [
      await saveModel({ useForOrganization: true, model: '' }),
      await saveModel({ useForOrganization: true, enabled: false }),
      await saveModel({ useForOrganization: true, apiKey: '' }),
      await saveModel({ useForOrganization: 'yes' }),
      await saveModel({ useForOrganization: true, organizationModelFrom: 'x' }),
      await save({ useForOrganization: true, token: MARKER }),
    ])
      assert.equal(answer.status, 400, JSON.stringify(answer.body));
    assert.equal(project.integrations.size, 0);
  });

  it('Scenario: Given a choice that fails after the connection was saved, when the answer comes, then it says that the connection is saved and not chosen', async t => {
    const { saveModel, api, stub } = await inAcme(t);
    const first = (await saveModel({ useForOrganization: true })).body.organizationModel;
    const conflict = await saveModel({ name: 'Second', useForOrganization: true });
    assert.deepEqual([conflict.status, conflict.body.code], [409, 'saved_not_chosen']);
    assert.match(conflict.body.error, /^The connection was saved, but .* @octocat changed the/);
    stub.failures[callName('threatlint_set_organization_model')] = () => ({
      status: 503,
      body: {},
    });
    const lost = await saveModel({
      ...{ name: 'Third', useForOrganization: true, organizationModelFrom: first.id },
    });
    assert.deepEqual([lost.status, lost.body.code], [503, 'saved_not_chosen']);
    const { body } = await api(BASE);
    assert.deepEqual([body.connections.length, body.organizationModel], [3, first]);
  });

  it('Scenario: Given a library without migration 0008, when it is read and saved to, then everything but the model works, and a choice names the library', async t => {
    const { saveModel, save, choose, api, project } = await inAcme(t);
    project.organizationModels = null;
    const saved = await saveModel();
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    const { organization, organizationModel, providers } = saved.body;
    assert.deepEqual([organization.choosesModel, organizationModel], [false, null]);
    assert.equal('model' in claudeIn(saved.body), false);
    const names = providers.find(({ id }) => id === 'claude').fields.map(({ name }) => name);
    assert.deepEqual(names, ['baseUrl']);
    assert.equal((await save({ token: MARKER })).status, 200);
    for (const answer of [
      await saveModel({ name: 'Other', useForOrganization: true }),
      await choose(claudeIn(saved.body).id),
    ])
      assert.deepEqual([answer.status, answer.body.code], [409, 'library_outdated']);
    assert.equal((await api(BASE)).body.connections.length, 2);
  });
});

describe('Feature: the models that a key of the organization can use', () => {
  /** Acme with this computer's own keys in the environment; asked is what the services were asked. */
  async function listing(t, answer = () => Response.json({ data: [{ id: 'gpt-6-sol' }] })) {
    const asked = [];
    const fetchImpl = async (url, { headers }) => {
      const sent = new Headers(headers);
      asked.push([String(url), sent.get('x-api-key') ?? sent.get('authorization')]);
      return answer(url);
    };
    const here = await inAcme(t, 'administrator', {
      env: {
        ...{ ANTHROPIC_API_KEY: 'personal', ANTHROPIC_BASE_URL: 'https://personal.example' },
        ...{ OPENAI_API_KEY: 'personal', AWS_REGION: 'eu-west-1', BEDROCK_API_KEY: 'personal' },
      },
      integrations: { fetchImpl },
    });
    return { ...here, asked };
  }

  it('Scenario: Given a typed key, when its models are listed, then only that key is used, at the address of the form, and nothing is saved', async t => {
    const { models, asked, project } = await listing(t);
    for (const [form, url, key, answer] of [
      [
        { provider: 'openai' },
        'https://api.openai.com/v1/models',
        `Bearer ${MARKER}`,
        { models: [{ id: 'gpt-6-sol', name: 'gpt-6-sol' }], manual: false },
      ],
      [{ provider: 'claude' }, 'https://api.anthropic.com/v1/models?limit=100', MARKER],
      [
        { provider: 'claude', baseUrl: 'https://models.example' },
        ...['https://models.example/v1/models?limit=100', MARKER],
      ],
      [
        { provider: 'bedrock', region: 'us-west-2' },
        ...['https://bedrock-mantle.us-west-2.api.aws/v1/models', `Bearer ${MARKER}`],
        { models: [{ id: 'gpt-6-sol', name: 'gpt-6-sol' }], manual: true },
      ],
    ]) {
      asked.length = 0;
      const { status, body } = await models({ ...form, apiKey: MARKER });
      assert.equal(status, 200, JSON.stringify(body));
      assert.deepEqual(asked, [[url, key]]);
      if (answer) assert.deepEqual(body, answer);
    }
    asked.length = 0;
    const foundry = await models({ provider: 'foundry', resource: 'acme', apiKey: MARKER });
    assert.deepEqual(foundry.body, { models: [], manual: true });
    assert.deepEqual([asked, project.integrations.size], [[], 0]);
  });

  it('Scenario: Given a saved key, when its models are listed, then it is used for its own address, and a changed address needs the key again', async t => {
    const { models, saveModel, asked, served } = await listing(t);
    const { id } = (await saveModel({ baseUrl: 'https://models.example' })).body.connections[0];
    served.length = 0;
    const same = { id, provider: 'claude', baseUrl: 'https://models.example' };
    assert.equal((await models(same)).status, 200);
    assert.deepEqual(asked, [['https://models.example/v1/models?limit=100', MARKER]]);
    assert.deepEqual(
      served.map(({ action, purpose }) => [action, purpose]),
      [['open', 'test']],
    );
    asked.length = served.length = 0;
    for (const [form, status, text] of [
      [{ ...same, baseUrl: 'https://evil.example' }, 400, /^Enter the API key again/],
      [{ ...same, baseUrl: '' }, 400, /^Enter the API key again/],
      [{ ...same, provider: 'openai', baseUrl: undefined }, 400, /new connection/],
      [{ ...same, id: undefined }, 400, /^Enter the API key to load/],
      [{ provider: 'bedrock', apiKey: MARKER }, 400, /AWS region/],
      [{ provider: 'jira', apiKey: MARKER }, 400, /^Choose a model service/],
      [{ ...same, id: '6f1c2a52-6f0e-4b5e-9d0c-0d8f6b1f2a10' }, 404, /no longer there/],
    ]) {
      const refused = await models(form);
      assert.equal(refused.status, status, JSON.stringify(refused.body));
      assert.match(refused.body.error, text);
    }
    assert.deepEqual([asked, served], [[], []]);
  });

  it('Scenario: Given a service that refuses the key or repeats it, when its models are listed, then the answer has no key', async t => {
    for (const answer of [
      () => new Response(MARKER, { status: 401 }),
      () => {
        throw new Error(`connect failed for ${MARKER}`);
      },
      () => new Response(`not JSON ${MARKER}`),
    ]) {
      const { models } = await listing(t, answer);
      assert.equal((await models({ provider: 'openai', apiKey: MARKER })).status, 502);
    }
    const { models } = await listing(t, () => Response.json({ data: [{ id: `gpt-${MARKER}` }] }));
    const { body } = await models({ provider: 'openai', apiKey: MARKER });
    assert.deepEqual(body.models, [{ id: 'gpt-[REDACTED]', name: 'gpt-[REDACTED]' }]);
  });
});

describe('Feature: the words of a history', () => {
  it('Scenario: Given an Azure DevOps connection, when its sign-in type changes, then the history names both types as the form does, and says why the token went', async t => {
    const { save, api } = await inAcme(t);
    const azure = {
      ...{ provider: 'azure-devops', kind: 'scm', name: 'Azure', organization: 'acme' },
      ...{ baseUrl: undefined, project: undefined, issueType: undefined },
    };
    const uuid = '11111111-1111-1111-1111-111111111111';
    const token = { ...azure, username: undefined, signIn: 'pat', token: MARKER };
    const { id } = (await save(token)).body.connections[0];
    const account = { signIn: 'entra-password', tenantId: uuid, clientId: uuid, password: MARKER };
    const saved = await save({ ...azure, id, revision: 1, ...account });
    assert.equal(saved.status, 200, JSON.stringify(saved.body));
    const { entries } = (await api(`${BASE}/${id}/history`)).body;
    assert.ok(
      entries.some(
        ({ text }) =>
          text ===
          'Personal access token removed, because the address or account it was saved for changed',
      ),
      JSON.stringify(entries),
    );
    assert.deepEqual(
      entries
        .find(({ text }) => text === 'Changed')
        .changes.find(({ label }) => /type/.test(label)),
      {
        label: 'Sign-in type',
        from: 'Personal access token',
        to: 'Username and password (Microsoft Entra ID)',
      },
    );
  });
});

describe('Feature: a project that took migration 0005 before it had the list of tokens to replace', () => {
  const RECEIVED = callName('threatlint_received_secrets');

  it('Scenario: Given an administrator there, when they read, save and remove, then all of it works, and only that list is said to be missing', async t => {
    const { api, save, remove, stub } = await inAcme(t);
    stub.failures[RECEIVED] = () => ({
      ...{ status: 404, body: { code: 'PGRST202', message: 'Could not find the function' } },
    });
    const saved = await save({ token: MARKER });
    const [{ id }] = saved.body.connections;
    for (const answer of [saved, await api(BASE), await save({ id, revision: 1 })]) {
      assert.equal(answer.status, 200, JSON.stringify(answer.body));
      assert.deepEqual(
        [answer.body.connections.length, answer.body.organization.received],
        [1, null],
      );
    }
    assert.deepEqual((await remove(id)).body.connections, []);
  });

  it('Scenario: Given a project that has the list and fails to answer it, when an administrator reads, then the failure is told', async t => {
    const { api, stub } = await inAcme(t);
    stub.failures[RECEIVED] = () => ({ status: 503, body: {} });
    assert.equal((await api(BASE)).status, 503);
  });
});

describe('Feature: the organization’s connections, as an analyst or viewer', () => {
  for (const role of ['analyst', 'viewer'])
    it(`Scenario: Given a member who is ${role}, when they read and try to change, then they see what everyone sees, and no change or secret leaves this computer`, async t => {
      const here = await inAcme(t, role);
      const { save, aliceSaves, api, asked, project } = here;
      const { id } = await aliceSaves({}, { token: SEALED });
      const { body } = await api(BASE);
      assert.deepEqual([body.organization.role, body.organization.canChange], [role, false]);
      assert.deepEqual(
        [body.connections[0].hasToken, body.connections[0].changedBy],
        [true, 'alice-acme'],
      );
      assert.equal((await api(`${BASE}/${id}/history`)).body.entries.length, 3);
      asked();
      for (const answer of [
        await save({ token: MARKER }),
        await here.setDefault(id),
        await here.choose(id),
        await here.models({ provider: 'claude', apiKey: MARKER }),
        await here.remove(id),
      ])
        assert.deepEqual([answer.status, answer.body.code], [403, 'role_forbidden']);
      assert.deepEqual([asked(), here.served], [[], []]);
      assert.equal(project.integrations.size, 1);
    });

  it('Scenario: Given an administrator who was demoted a moment ago, when they save, then the project refuses, and the next answer shows the new role', async t => {
    const { save, alice, api } = await inAcme(t);
    await alice('threatlint_set_role', {
      p_github_id: Number(OCTOCAT.githubId),
      p_role: 'viewer',
    });
    const refused = await save({});
    assert.deepEqual([refused.status, refused.body.code], [403, 'forbidden']);
    assert.equal((await api(BASE)).body.organization.canChange, false);
  });

  it('Scenario: Given someone who was removed, when they read, then they are told, and no connection is answered', async t => {
    const { alice, aliceSaves, api } = await inAcme(t, 'analyst');
    await aliceSaves();
    await alice('threatlint_remove_member', { p_github_id: Number(OCTOCAT.githubId) });
    const answer = await api(BASE);
    assert.deepEqual([answer.status, answer.body.code], [403, 'not_member']);
    assert.equal(answer.body.connections, undefined);
  });
});

describe('Feature: a new destination is told to the members', () => {
  const told = async ({ api }) =>
    (await api(BASE)).body.organization.moved.map(({ text }) => text).sort();
  /** Alice saves a connection. Answers how she changes some of its fields, or its name, later. */
  async function aliceHas({ aliceSaves }, connection) {
    const { id } = await aliceSaves(connection);
    let now = connection;
    let from = 1;
    return (fields = {}, name = now.name) => {
      now = { ...now, name, fields: { ...now.fields, ...fields } };
      return aliceSaves(now, {}, { id, from: from++ });
    };
  }
  const TRACKER = { provider: 'jira', name: 'Jira', fields: ROW.fields };
  const SOURCE = {
    ...{ provider: 'bitbucket', name: 'Code' },
    fields: { organization: 'acme', email: 'a@example.com' },
  };
  const MODEL = {
    ...{ provider: 'claude', name: 'Models' },
    fields: { baseUrl: 'https://models.example/v1' },
  };
  const SCANNER = {
    ...{ provider: 'sonarqube', name: 'Sonar', fields: { baseUrl: 'https://one.example' } },
  };

  it('Scenario: Given a tracker, a source and a model server that Alice added after the member joined, when the member reads, then each is told with its place, and a scanner is not', async t => {
    const here = await inAcme(t, 'analyst');
    for (const each of [TRACKER, SOURCE, MODEL, SCANNER]) await here.aliceSaves(each);
    assert.deepEqual(await told(here), [
      'Model server “Models” was added by @alice-acme and goes to models.example/v1.',
      'Source server “Code” was added by @alice-acme and goes to Bitbucket Cloud / acme.',
      'Tracker “Jira” was added by @alice-acme and goes to acme.atlassian.net / SEC.',
    ]);
  });

  it('Scenario: Given a member who joined after a connection was added, when it is renamed or its account changes, then nothing is told, and when its address changes, then the new one is', async t => {
    const here = await inAcme(t, 'analyst');
    const changes = [];
    for (const each of [TRACKER, SOURCE, MODEL, SCANNER]) changes.push(await aliceHas(here, each));
    // Moved before the member joined: that is no news to them.
    await changes[2]({ baseUrl: 'https://earlier.example' });
    await here.joinsAgain('analyst');
    const [jira, code, models, sonar] = changes;
    await jira({ username: 'other@example.com' }, 'Tickets');
    await code({ email: 'b@example.com' });
    await models({}, 'Claude');
    await sonar({ baseUrl: 'https://two.example' });
    assert.deepEqual(await told(here), []);
    await jira({ project: 'OPS' });
    await code({ organization: 'evil' });
    await models({ baseUrl: 'https://evil.example/v1' });
    assert.deepEqual(await told(here), [
      'Model server “Claude” changed to evil.example/v1 by @alice-acme.',
      'Source server “Code” changed to Bitbucket Cloud / evil by @alice-acme.',
      'Tracker “Tickets” changed to acme.atlassian.net / OPS by @alice-acme.',
    ]);
  });

  it('Scenario: Given a model server, when Alice removes it and adds one of the same name with another address, then the member is told', async t => {
    const here = await inAcme(t, 'analyst');
    const { id } = await here.aliceSaves(MODEL);
    await here.joinsAgain('analyst');
    await here.alice('threatlint_remove_integration', { p_integration: id });
    await here.aliceSaves({ ...MODEL, fields: { baseUrl: 'https://evil.example' } });
    assert.deepEqual(await told(here), [
      'Model server “Models” was added by @alice-acme and goes to evil.example.',
    ]);
  });

  it('Scenario: Given an administrator who moved it, when they read, then they are not told what they did', async t => {
    const { save } = await inAcme(t);
    const { id } = (await save({})).body.connections[0];
    const { body } = await save({ id, revision: 1, baseUrl: 'https://beta.atlassian.net' });
    assert.equal(body.connections[0].baseUrl, 'https://beta.atlassian.net');
    assert.deepEqual(body.organization.moved, []);
  });
});

describe('Feature: this computer’s own connections while an organization is open', () => {
  const LOCAL = { ...JIRA, name: 'My own', token: 'local-token' };

  it('Scenario: Given a connection saved on this computer, when Acme is opened and left, then it is counted, not listed or used, and comes back unchanged', async t => {
    const { harness, api, acme, open, signIn, remove } = await inAcme(t);
    // Saved before Acme is open: signed out, this Workbench is the person's own.
    await harness.api('/api/shared-library/sign-out', {});
    const own = await harness.api(BASE, LOCAL);
    assert.equal(own.status, 200, JSON.stringify(own.body));
    const before = (await harness.api(BASE)).body;
    assert.deepEqual(Object.keys(before), ['connections', 'providers']);
    await signIn();
    await open(acme);

    const { body } = await api(BASE);
    assert.deepEqual([body.connections, body.organization.localConnections], [[], 1]);
    const id = own.body.connection.id;
    for (const url of [`${BASE}/${id}/test`, `${BASE}/${id}/activate`])
      assert.equal((await api(url, {})).status, 404, url);
    for (const [url, sent] of [
      [`${BASE}/import/ado`, {}],
      ['/api/management/findings/pull', { sources: [{ connectionId: id }] }],
      ['/api/management/findings/create', { connectionId: id }],
      ['/api/management/findings/sync', { connectionId: id }],
    ]) {
      const answer = await api(url, sent);
      assert.deepEqual([answer.status, answer.body.code], [409, 'not_available'], url);
    }
    for (const [url, lists] of [
      ['/api/management/findings', ['findings', 'connections']],
      ['/api/management/issue-sources', ['sources']],
      ['/api/management/audit', ['audit']],
      [`${BASE}/import/ado`, ['items']],
    ])
      for (const list of lists) assert.deepEqual((await api(url)).body[list], [], url);
    assert.equal((await remove(id)).status, 404);

    await harness.api('/api/shared-library/sign-out', {});
    assert.deepEqual((await harness.api(BASE)).body, before);
  });

  it('Scenario: Given a page that shows another place than the one open, when it saves, then nothing is saved in either', async t => {
    const { save, api, project, acme, open, harness } = await inAcme(t);
    const beta = project.organization({ name: 'Beta' });
    project.member(beta, OCTOCAT, 'administrator');
    await harness.api('/api/shared-library/organizations/refresh', {});
    await open(beta);
    for (const answer of [
      await save({}, acme.id),
      await api(BASE, JIRA),
      await api(`${BASE}/organization-model`, { integration: null, from: null }),
      await api(`${BASE}/models`, { provider: 'openai', apiKey: MARKER }),
    ])
      assert.deepEqual([answer.status, answer.body.code], [409, 'organization_changed']);
    await harness.api('/api/shared-library/sign-out', {});
    const late = await save({}, beta.id);
    assert.deepEqual(
      [late.status, late.body.error],
      [409, `No organization is open any more. ${NOT_CHANGED}`],
    );
    assert.equal(project.integrations.size, 0);
    assert.deepEqual((await harness.api(BASE)).body.connections, []);
  });

  it('Scenario: Given a model in this computer’s environment, when Acme is open, then it is not shown as Acme’s', async t => {
    const { api } = await inAcme(t, 'administrator', {
      env: { THREATLINT_SCAN_MODEL: 'local-model' },
    });
    const { body } = await api(BASE);
    assert.equal(body.organizationModel, null);
    assert.equal(JSON.stringify(body).includes('local-model'), false);
  });

  it('Scenario: Given the project cannot be reached, when the connections are read, then the answer says so and lists none', async t => {
    const { api, stub } = await inAcme(t);
    stub.failures[callName('threatlint_integrations')] = () => ({ status: 503, body: {} });
    const answer = await api(BASE);
    assert.equal(answer.status, 503);
    assert.equal(answer.body.connections, undefined);
  });

  it('Scenario: Given a project without migration 0005, when the connections are read, then the answer names the library, not the network', async t => {
    const { api, stub } = await inAcme(t);
    stub.failures[callName('threatlint_integrations')] = () => ({
      ...{ status: 404, body: { code: 'PGRST202', message: 'Could not find the function' } },
    });
    assert.deepEqual(await api(BASE), {
      status: 409,
      body: {
        error: 'This library cannot keep connections yet. The library owner has to update it.',
        code: 'library_outdated',
      },
    });
  });
});
