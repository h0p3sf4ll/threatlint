'use strict';

/**
 * Feature: the credential service of a project (deploy/supabase/functions/threatlint-credentials) is
 * the only place that opens an organization's saved secrets, and only for whom the database lets it.
 * It runs here in Node with the database of helpers/supabase-orgs-fake.cjs; nothing leaves the machine.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { describe, it } = require('node:test');
const { createRecordCodec } = require('../lib/organization-records/codec.cjs');
const {
  ORGANIZATION_PROVIDERS,
  sealBinding,
} = require('../lib/organization-data/integration-providers.cjs');
const { FILE, bindingsModule } = require('../scripts/credential-bindings.cjs');
const { KEY, codec, credentialService } = require('./helpers/credential-service.cjs');
const {
  ALICE_GITHUB,
  KEY: PUBLISHABLE,
  OCTOCAT,
  PROJECT_URL,
} = require('./helpers/supabase-auth-stub.cjs');
const {
  BOB_GITHUB,
  CAROL_GITHUB,
  startOrganizationsProject,
} = require('./helpers/supabase-orgs-fake.cjs');

const ID = 'cccccccc-0000-4000-8000-00000000000c';
const SECRET = 'marker-ünïcode-4d1e';
const FIELDS = Object.freeze({ baseUrl: 'https://acme.atlassian.net', project: 'SEC' });
const JIRA = Object.freeze({
  ...{ provider: 'jira', name: 'Jira', enabled: true, isDefault: true, fields: FIELDS },
});

/** Acme (Alice administers, Bob is an analyst, Carol a viewer) and its service. */
async function project(t, options) {
  const fake = await startOrganizationsProject(t);
  const acme = fake.organization({ name: 'Acme' });
  fake.member(acme, ALICE_GITHUB, 'administrator');
  fake.member(acme, BOB_GITHUB, 'analyst');
  fake.member(acme, CAROL_GITHUB, 'viewer');
  const logged = [];
  t.mock.method(console, 'error', (...parts) => logged.push(parts.join(' ')));
  let handle = await credentialService(fake.stub.fetchImpl, options);
  const tokens = new Map();
  async function ask(person, body, { headers = {}, method = 'POST' } = {}) {
    if (person && !tokens.has(person)) tokens.set(person, await fake.signIn(person));
    const response = await handle(
      new Request(`${PROJECT_URL}/functions/v1/threatlint-credentials`, {
        method,
        headers: {
          apikey: PUBLISHABLE,
          ...(person ? { Authorization: `Bearer ${tokens.get(person)}` } : {}),
          ...headers,
        },
        ...(method === 'POST'
          ? { body: typeof body === 'string' ? body : JSON.stringify(body) }
          : {}),
      }),
    );
    return { status: response.status, body: await response.json() };
  }
  const place = { organization: acme.id, integration: ID };
  return {
    ...{ fake, acme, logged, ask, place },
    seal: (person, change = {}) =>
      ask(person, {
        ...{ action: 'seal', ...place, provider: 'jira', fields: FIELDS },
        ...{ secrets: { token: SECRET }, ...change },
      }),
    open: (person, change = {}) =>
      ask(person, { action: 'open', ...place, purpose: 'review', ...change }),
    save: (token, change = {}) =>
      fake.call(ALICE_GITHUB, 'threatlint_save_integration', {
        ...{ p_org: acme.id, p_integration: ID, p_revision: 0, p_connection: JIRA },
        ...{ p_secrets: { token }, ...change },
      }),
    /** The same project with other keys. */
    async rekey(changed) {
      handle = await credentialService(fake.stub.fetchImpl, changed);
    },
  };
}
const codeOf = ({ status, body }) => [status, /^(\w+): /.exec(body.message)?.[1] ?? body.code];

describe('Feature: the credential service', () => {
  it('Scenario: Given the Workbench’s table of what each secret is bound to, when it is compared with the service’s copy, then both are the same', () => {
    assert.equal(
      fs.readFileSync(FILE, 'utf8'),
      bindingsModule(),
      'run: node web/scripts/credential-bindings.cjs',
    );
  });

  it('Scenario: Given every provider and secret, when the service seals it, then the Workbench’s codec opens it with its own binding', async t => {
    const { ask, place } = await project(t);
    for (const { id: provider, fields: known, secrets } of ORGANIZATION_PROVIDERS) {
      const fields = Object.fromEntries(known.map(({ name }) => [name, `value of ${name}`]));
      const typed = Object.fromEntries(secrets.map(({ name }) => [name, `${SECRET} ${name}`]));
      const { status, body } = await ask(ALICE_GITHUB, {
        ...{ action: 'seal', ...place, provider, fields, secrets: typed },
      });
      assert.equal(status, 200, provider);
      for (const [name, text] of Object.entries(typed))
        assert.equal(
          codec.open(body.secrets[name], sealBinding({ ...place, provider, name, fields })),
          text,
        );
    }
  });

  it('Scenario: Given a saved secret, when an administrator or analyst uses the connection, then they get it opened and the receipt is written, and a viewer or stranger gets the database’s refusal', async t => {
    const { seal, save, open, fake } = await project(t);
    const sealed = (await seal(ALICE_GITHUB)).body.secrets.token;
    assert.equal((await save(sealed)).status, 200);
    for (const person of [ALICE_GITHUB, BOB_GITHUB]) {
      const { status, body } = await open(person);
      assert.equal(status, 200, JSON.stringify(body));
      assert.deepEqual([body.fields, body.secrets], [FIELDS, { token: SECRET }]);
    }
    assert.deepEqual(codeOf(await open(CAROL_GITHUB)), [403, 'forbidden']);
    assert.deepEqual(codeOf(await open(OCTOCAT)), [403, 'not_member']);
    assert.deepEqual(
      [...fake.integrations.get(ID).secrets[0].received_by.keys()].sort(),
      [ALICE_GITHUB, BOB_GITHUB].map(({ githubId }) => String(githubId)).sort(),
    );
  });

  it('Scenario: Given a connection that is turned off, when it is opened to test it, then only an administrator gets it, and an analyst leaves no receipt', async t => {
    const { seal, save, open, fake } = await project(t);
    const sealed = (await seal(ALICE_GITHUB)).body.secrets.token;
    await save(sealed, { p_connection: { ...JIRA, enabled: false, isDefault: false } });
    for (const purpose of ['test', 'review'])
      assert.notEqual((await open(BOB_GITHUB, { purpose })).status, 200, purpose);
    assert.deepEqual(codeOf(await open(BOB_GITHUB, { purpose: 'test' })), [403, 'forbidden']);
    assert.deepEqual([...fake.integrations.get(ID).secrets[0].received_by.keys()], []);
    const tested = await open(ALICE_GITHUB, { purpose: 'test' });
    assert.deepEqual([tested.status, tested.body.secrets], [200, { token: SECRET }]);
  });

  it('Scenario: Given anyone but an administrator, or a suspended organization, when a secret is to be sealed, then it is refused', async t => {
    const { seal, fake, acme } = await project(t);
    for (const [person, code] of [
      [BOB_GITHUB, 'forbidden'],
      [CAROL_GITHUB, 'forbidden'],
      [OCTOCAT, 'not_member'],
    ])
      assert.deepEqual(codeOf(await seal(person)), [403, code]);
    fake.suspend(acme, true);
    assert.deepEqual(codeOf(await seal(ALICE_GITHUB)), [400, 'suspended']);
  });

  it('Scenario: Given a sealed secret that was moved to another address or changed, when the connection is used, then it does not open and the answer holds neither form of it', async t => {
    const { seal, save, open, logged } = await project(t);
    const sealed = (await seal(ALICE_GITHUB)).body.secrets.token;
    const elsewhere = { ...JIRA, fields: { ...FIELDS, baseUrl: 'https://evil.atlassian.net' } };
    await save(sealed, { p_connection: elsewhere });
    const broken = `${sealed.slice(0, -6)}${sealed.at(-6) === 'A' ? 'B' : 'A'}${sealed.slice(-5)}`;
    const said = [await open(ALICE_GITHUB)];
    for (const [at, value] of [broken, codec.seal('x', 'another binding')].entries()) {
      await save(value, { p_revision: at + 1, p_connection: JIRA });
      said.push(await open(ALICE_GITHUB));
    }
    for (const answer of said) assert.deepEqual(codeOf(answer), [409, 'unreadable']);
    assert.doesNotMatch(JSON.stringify([said, logged]), /v1:|marker/);
  });

  it('Scenario: Given a new key, when the earlier one is kept as a previous key, then old secrets open and new ones use the new key; without it they do not open', async t => {
    const { seal, save, open, rekey } = await project(t);
    await save((await seal(ALICE_GITHUB)).body.secrets.token);
    const next = crypto.randomBytes(32);
    await rekey({ key: next.toString('base64'), previousKeys: ` ${KEY} ,` });
    assert.equal((await open(ALICE_GITHUB)).body.secrets.token, SECRET);
    const renewed = (await seal(ALICE_GITHUB)).body.secrets.token;
    assert.ok(createRecordCodec({ key: next }).sealedWith(renewed));
    await rekey({ key: next.toString('base64') });
    assert.deepEqual(codeOf(await open(ALICE_GITHUB)), [409, 'unreadable']);
  });

  it('Scenario: Given no key or one that is not 32 bytes, when anything is asked, then it says that it is not configured, and the database is not asked', async t => {
    const { seal, open, ask, rekey, fake } = await project(t);
    assert.deepEqual((await ask(ALICE_GITHUB, { action: 'status' })).body, { ready: true });
    const before = fake.stub.calls.length;
    for (const key of ['', 'c2hvcnQ=', 'not base64!']) {
      await rekey({ key });
      for (const answer of [
        await ask(ALICE_GITHUB, { action: 'status' }),
        await seal(ALICE_GITHUB),
        await open(ALICE_GITHUB),
      ])
        assert.deepEqual(codeOf(answer), [503, 'not_configured']);
    }
    assert.equal(fake.stub.calls.length, before);
  });

  it('Scenario: Given requests that are not as they must be, when they are sent, then each is refused before the database is asked', async t => {
    const { ask, seal, open, fake } = await project(t);
    await ask(ALICE_GITHUB, { action: 'status' });
    const before = fake.stub.calls.length;
    for (const [answer, status] of [
      [await ask(ALICE_GITHUB, null, { method: 'GET' }), 405],
      [await ask(null, { action: 'status' }), 401],
      [await ask(ALICE_GITHUB, { action: 'status' }, { headers: { origin: PROJECT_URL } }), 403],
      [await ask(ALICE_GITHUB, 'x'.repeat(129 * 1024)), 413],
      [await ask(ALICE_GITHUB, '{'), 400],
      [await ask(ALICE_GITHUB, []), 400],
      [await ask(ALICE_GITHUB, { action: 'toString' }), 400],
      [await open(ALICE_GITHUB, { organization: '../x' }), 400],
      [await open(ALICE_GITHUB, { integration: 'x' }), 400],
      [await open(ALICE_GITHUB, { purpose: 'Not one' }), 400],
      [await seal(ALICE_GITHUB, { provider: 'constructor' }), 400],
      [await seal(ALICE_GITHUB, { fields: { project: 5 } }), 400],
      [await seal(ALICE_GITHUB, { secrets: {} }), 400],
      [await seal(ALICE_GITHUB, { secrets: { password: SECRET } }), 400],
      [await seal(ALICE_GITHUB, { secrets: { token: 'x'.repeat(32 * 1024 + 1) } }), 400],
    ]) {
      assert.equal(answer.status, status, JSON.stringify(answer));
      assert.equal(JSON.stringify(answer).includes(SECRET), false);
    }
    assert.equal(fake.stub.calls.length, before);
  });

  it('Scenario: Given a database that is out of reach, when a secret is used, then it is unavailable and nothing else is said', async t => {
    const { open, rekey } = await project(t);
    await rekey({
      fetchImpl: async () => {
        throw new TypeError(`cannot reach ${SECRET}`);
      },
    });
    const answer = await open(ALICE_GITHUB);
    assert.deepEqual(codeOf(answer), [503, 'unavailable']);
    assert.equal(JSON.stringify(answer).includes(SECRET), false);
  });
});
