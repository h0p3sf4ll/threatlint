'use strict';

/**
 * Feature: the connections and settings of the open organization over HTTP, through the whole
 * Workbench (web/lib/routes/organization-integrations.cjs, shared-library/organization-configuration.cjs
 * and organization-data/integrations.cjs): every member sees the same, only an administrator changes
 * it, no answer, log line or request to the project holds a typed secret, and no connection of this
 * computer or its environment stands in for the organization's.
 *
 * The project is the one in memory of helpers/supabase-orgs-fake.cjs (0004 and 0005); no scenario
 * reaches the network. What the project itself refuses is in organizations-conformance.cjs.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { sealBinding } = require('../lib/organization-data/integration-providers.cjs');
const { OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { callName } = require('./helpers/supabase-orgs-fake.cjs');
const { codec, credentialService, noService } = require('./helpers/credential-service.cjs');
const { BASE, MARKER, JIRA, ROW, inAcme } = require('./helpers/organization-workbench.cjs');

const SEALED = codec.seal('x', 'y');
const SAVE = callName('threatlint_save_integration');
const NOT_CHANGED = 'Nothing was changed. Load the page again.';

const only = (rows, name) => rows.find(row => row.name === name);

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

  it('Scenario: Given a default or a setting whose answer was lost, when it was changed all the same, then it counts as made', async t => {
    const { save, setDefault, set, project } = await inAcme(t);
    const { id } = (await save({ isDefault: false })).body.connections[0];
    project.loseAnswer('threatlint_set_default_integration');
    const chosen = await setDefault(id);
    assert.deepEqual([chosen.status, chosen.body.connections?.[0].isDefault], [200, true]);
    project.loseAnswer('threatlint_set_setting');
    const changed = await set('aws_region', 'eu-central-1');
    assert.equal(changed.status, 200, JSON.stringify(changed.body));
    assert.equal(only(changed.body.settings, 'aws_region').value, 'eu-central-1');
  });

  it('Scenario: Given a project that fails before it changes anything, when a connection or setting is changed, then no change is told as made', async t => {
    const { save, api, setDefault, remove, set, stub } = await inAcme(t);
    const { id } = (await save({ isDefault: false })).body.connections[0];
    const setting = only((await set('aws_region', 'us-east-1')).body.settings, 'aws_region');
    const before = (await api(BASE)).body;
    for (const [name, change] of [
      ['save_integration', () => save({ name: 'Another' })],
      ['save_integration', () => save({ id, revision: 1, name: 'Changed', isDefault: false })],
      ['remove_integration', () => remove(id)],
      ['set_default_integration', () => setDefault(id)],
      ['set_setting', () => set('aws_region', 'eu-central-1', setting.id)],
      ['set_setting', () => set('aws_role', 'reader')],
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

  it('Scenario: Given settings, when one is saved, saved from an old page and cleared, then the list says who set it, and the old page is refused', async t => {
    const { set } = await inAcme(t);
    const first = only((await set('aws_region', 'eu-central-1')).body.settings, 'aws_region');
    assert.deepEqual([first.value, first.setBy], ['eu-central-1', 'octocat']);
    const stale = await set('aws_region', 'us-east-1');
    assert.deepEqual([stale.status, stale.body.code], [409, 'changed_meanwhile']);
    const cleared = only((await set('aws_region', '', first.id)).body.settings, 'aws_region');
    assert.equal(cleared.value, null);
    assert.equal((await set('aws_region', 'nowhere', cleared.id)).status, 400);
    assert.equal((await set('aws_region', 'us-east-1', 'x')).status, 400);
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
        error:
          'Acme is suspended by the library owner. Its connections and settings can be read, and connections can be removed.',
        code: 'suspended',
      },
    });
    assert.equal((await remove(id)).status, 200);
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
    const { api, save, set, remove, stub } = await inAcme(t);
    stub.failures[RECEIVED] = () => ({
      ...{ status: 404, body: { code: 'PGRST202', message: 'Could not find the function' } },
    });
    const saved = await save({ token: MARKER });
    const [{ id }] = saved.body.connections;
    for (const answer of [saved, await api(BASE), await set('aws_region', 'us-east-1')]) {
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
        await here.set('aws_region', 'us-east-1'),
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
      await api(`${BASE}/settings`, { name: 'aws_region', value: 'us-east-1' }),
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

  it('Scenario: Given settings of this computer’s environment, when Acme is open, then none of them is shown as Acme’s', async t => {
    const { api } = await inAcme(t, 'administrator', {
      env: { THREATLINT_AWS_REGION: 'eu-west-9', THREATLINT_SCAN_MODEL: 'local-model' },
    });
    const { body } = await api(BASE);
    assert.ok(body.settings.every(row => row.value === null));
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
