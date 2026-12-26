'use strict';

/**
 * The model an organization reviews with (deploy/supabase/migrations/0009_threatlint_organization_model.sql).
 * What each function answers, and when a choice ends, are scenarios of
 * helpers/organizations-conformance.cjs, which runs against the database too; here is what only the
 * migrations have: the same providers as in the code, what 0009 replaces of 0005, projects from before
 * it, applying them again, two people at once, the gateway's entrance, and the rights.
 *
 * The first feature reads the files. The other needs a real PostgreSQL: it is skipped unless
 * THREATLINT_TEST_DATABASE_URL names a disposable loopback server (helpers/supabase-pg.cjs).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  ORGANIZATION_PROVIDERS,
  addressFields,
  boundFields,
  databaseKind,
} = require('../lib/organization-data/integration-providers.cjs');
const {
  supabaseDatabase,
  migrationSql,
  personRole,
  runAs,
  addGithubPerson,
  SKIP,
  ANON_ROLE,
  GATEWAY_ROLE,
} = require('./helpers/supabase-pg.cjs');

const BEFORE = Object.freeze(['0001', '0002', '0003', '0004', '0005', '0006', '0007', '0008']);
const MIGRATIONS = Object.freeze([...BEFORE, '0009']);
const ALICE = Object.freeze({
  ...{ userId: '11111111-1111-4111-8111-111111111111', githubId: 1000001 },
  ...{ login: 'alice', name: 'alice', email: 'alice@example.com' },
});
const BOB = Object.freeze({
  ...{ userId: '22222222-2222-4222-8222-222222222222', githubId: 1000002 },
  ...{ login: 'bob', name: 'bob', email: 'bob@example.com' },
});
const CASTS = Object.freeze({
  ...{ p_org: 'text', p_name: 'text', p_login: 'text', p_role: 'text', p_request: 'uuid' },
  ...{ p_github_id: 'bigint', p_integration: 'uuid', p_revision: 'integer', p_from: 'bigint' },
  p_actor: 'bigint',
});
/** The format of a sealed secret, of nothing: the project cannot tell. */
const SEALED = `v1:0123abcd:${Buffer.alloc(40, 7).toString('base64')}`;

/** public.threatlint_<name> as role, each argument named as PostgREST passes it. */
async function call(db, role, name, args = {}) {
  const named = Object.keys(args).map((key, n) => `${key} => $${n + 1}::${CASTS[key] ?? 'jsonb'}`);
  const values = Object.values(args).map(value =>
    value && typeof value === 'object' ? JSON.stringify(value) : value,
  );
  const { rows } = await runAs(
    db,
    role,
    `SELECT public.threatlint_${name}(${named.join(', ')}) AS answer`,
    values,
  );
  return rows[0].answer;
}
const desk = (db, who, name, args) => call(db, personRole(who), name, args);
const gate = (db, who, name, args) =>
  call(db, GATEWAY_ROLE, `gw_${name}`, { p_actor: who.githubId, ...args });
const rowsOf = async (db, sql, params = []) => (await db.query(sql, params)).rows;

/** Acme with its administrator Alice and the analyst Bob, in a project with these migrations. */
async function project(t, migrations = MIGRATIONS) {
  const db = await supabaseDatabase(t, { migrations, later: migrations !== BEFORE });
  for (const person of [ALICE, BOB]) {
    await addGithubPerson(db, person);
    await desk(db, person, 'sync_me');
  }
  const request = { p_name: 'Acme', p_request: crypto.randomUUID() };
  const { id: acme } = await desk(db, ALICE, 'create_organization', request);
  const bob = { p_github_id: BOB.githubId, p_login: BOB.login, p_name: BOB.name };
  await desk(db, ALICE, 'add_member', { p_org: acme, ...bob, p_role: 'analyst' });
  await desk(db, BOB, 'accept_organization', { p_org: acme });
  return { db, acme };
}

/** Saves a model service of Acme as Alice: its id. */
async function save(db, org, { id = crypto.randomUUID(), from = 0, fields, provider } = {}) {
  await desk(db, ALICE, 'save_integration', {
    ...{ p_org: org, p_integration: id, p_revision: from },
    p_connection: {
      ...{ provider: provider ?? 'claude', name: 'Model service', enabled: true },
      ...{ isDefault: false, fields: fields ?? { model: 'model-a' } },
    },
    p_secrets: { apiKey: SEALED },
  });
  return id;
}
const choose = (db, org, id, from = null, act = desk) =>
  act(db, ALICE, 'set_organization_model', { p_org: org, p_integration: id, p_from: from });
const MODELS = 'SELECT * FROM threatlint_private.organization_models ORDER BY id';

/** The providers as integration_provider of a migration has them: { <id>: {kind, fields, …} }. */
const providersIn = version =>
  Object.fromEntries(
    [...migrationSql(version).matchAll(/^ {4}\('([a-z-]+)', '(\{[^']+\})'::jsonb\)/gm)].map(
      ([, id, json]) => [id, JSON.parse(json)],
    ),
  );
/** The statement of a function of a migration. */
const functionIn = (version, name) =>
  migrationSql(version).match(
    new RegExp(`^create or replace function threatlint_private\\.${name}\\([^]*?^\\$\\$;$`, 'm'),
  )[0];

describe('Feature: the files of 0005 and 0009', () => {
  it('Scenario: Given the table of providers in the code and in 0009 when they are compared then they are the same', () => {
    const inCode = ORGANIZATION_PROVIDERS.map(provider => [
      provider.id,
      {
        kind: databaseKind(provider),
        fields: provider.fields.map(({ name }) => name).sort(),
        address: addressFields(provider.id),
        secrets: Object.fromEntries(
          provider.secrets.map(({ name }) => [name, [...boundFields(provider.id, name)]]),
        ),
      },
    ]);
    const inDatabase = providersIn('0009');
    for (const provider of Object.values(inDatabase)) provider.fields.sort();
    assert.deepEqual(inDatabase, Object.fromEntries(inCode));
  });

  it('Scenario: Given 0005’s providers when 0009 replaces them then only the model services have more fields, and no secret or address changes', () => {
    const [before, after] = ['0005', '0009'].map(providersIn);
    const more = {};
    for (const [id, { fields, ...others }] of Object.entries(after)) {
      const { fields: old, ...same } = before[id];
      assert.deepEqual(others, same, id);
      assert.deepEqual(fields.slice(0, old.length), old, id);
      if (fields.length > old.length) more[id] = fields.slice(old.length);
    }
    assert.deepEqual(Object.keys(after), Object.keys(before));
    const model = ['model', 'effort'];
    assert.deepEqual(more, {
      ...{ claude: model, bedrock: model, foundry: ['family', ...model] },
      ...{ openai: model, gemini: model, grok: model },
    });
  });

  it('Scenario: Given the functions of 0005 that 0009 replaces when they are compared then 0009 adds its own lines and changes nothing else', () => {
    const own =
      '  perform threatlint_private.drop_unusable_model(p_actor, p_org, p_integration);\n';
    for (const [name, added, without] of [
      ['op_save_integration', own, ''],
      ['op_remove_integration', own, ''],
      ['require_configurator', "'setting_set', 'organization_model_set'", "'setting_set'"],
    ]) {
      const replaced = functionIn('0009', name);
      assert.equal(replaced.split(added).length, 2, name);
      assert.equal(replaced.replace(added, without), functionIn('0005', name), name);
    }
  });

  it('Scenario: Given the kinds of events that 0005 and 0008 list when 0009 sets the list then it has every one of them, and its own two', () => {
    const kindsIn = version =>
      migrationSql(version)
        .match(/check \(kind in \(([^)]+)\)\)/)[1]
        .match(/'\w+'/g)
        .map(kind => kind.slice(1, -1))
        .sort();
    assert.deepEqual(kindsIn('0008'), kindsIn('0005'));
    const own = ['organization_model_cleared', 'organization_model_set'];
    assert.deepEqual(kindsIn('0009'), [...kindsIn('0008'), ...own].sort());
  });
});

describe('Feature: the organization’s model in a real project', { skip: SKIP }, () => {
  it('Scenario: Given the function of 0009 when the providers are asked for then it answers its table, and nothing for another name', async t => {
    const db = await supabaseDatabase(t, { migrations: MIGRATIONS });
    for (const [id, provider] of [...Object.entries(providersIn('0009')), ['other', null]]) {
      const [row] = await rowsOf(db, 'SELECT threatlint_private.integration_provider($1) AS p', [
        id,
      ]);
      assert.deepEqual(row.p, provider, id);
    }
  });

  it('Scenario: Given a project with connections from before 0009 when it is applied, and again, then they stay as they were, none is chosen, and 0006 to 0008 can still be applied but 0005 refuses', async t => {
    const { db, acme } = await project(t, BEFORE);
    const id = await save(db, acme, { fields: {} });
    await assert.rejects(save(db, acme), /invalid: this provider has no field/);
    const list = () => desk(db, BOB, 'integrations', { p_org: acme });
    const before = await list();
    await db.migrate('0009');
    assert.deepEqual(await list(), before);
    assert.deepEqual(await desk(db, BOB, 'organization_model', { p_org: acme }), {
      ...{ change: before.change, model: null },
    });
    await save(db, acme, { id, from: 1 });
    await choose(db, acme, id);
    const [chosen, rows] = [await list(), await rowsOf(db, MODELS)];
    for (const migration of ['0009', '0006', '0007', '0008', '0009']) await db.migrate(migration);
    await assert.rejects(db.migrate('0005'), /migration 0009, which builds on 0005/);
    assert.deepEqual(await list(), chosen);
    assert.deepEqual(await rowsOf(db, MODELS), rows);
    await desk(db, ALICE, 'remove_integration', { p_org: acme, p_integration: id });
    assert.deepEqual(
      (await rowsOf(db, MODELS)).map(row => row.integration_id),
      [id, null],
    );
  });

  it('Scenario: Given a project without 0008 when 0009 is applied then it refuses and changes nothing', async t => {
    const db = await supabaseDatabase(t, { migrations: BEFORE.slice(0, 7), later: false });
    await assert.rejects(db.migrate('0009'), /Apply 0008_threatlint_github_access.sql first/);
    const [row] = await rowsOf(
      db,
      "SELECT to_regclass('threatlint_private.organization_models') AS t",
    );
    assert.equal(row.t, null);
  });

  it('Scenario: Given two choices from the same one at once when both run then one counts and the other is refused', async t => {
    const { db, acme } = await project(t);
    const ids = [await save(db, acme), await save(db, acme, { provider: 'openai' })];
    const outcomes = await Promise.allSettled(ids.map(id => choose(db, acme, id)));
    assert.deepEqual(outcomes.map(({ status }) => status).sort(), ['fulfilled', 'rejected']);
    assert.match(
      outcomes.find(({ reason }) => reason).reason.message,
      /^conflict: @alice changed the organization model/,
    );
    assert.equal((await rowsOf(db, MODELS)).length, 1);
  });

  it('Scenario: Given the gateway’s entrance when an administrator chooses and an analyst reads and chooses then it answers as the desktop’s, and the analyst’s choice is forbidden', async t => {
    const { db, acme } = await project(t);
    const id = await save(db, acme);
    const chosen = await choose(db, acme, id, null, gate);
    assert.equal(chosen.model.integration, id);
    for (const act of [desk, gate])
      assert.deepEqual(await act(db, BOB, 'organization_model', { p_org: acme }), chosen);
    await assert.rejects(
      gate(db, BOB, 'set_organization_model', { p_org: acme, p_integration: null }),
      /forbidden:/,
    );
  });

  it('Scenario: Given the table of 0009, when a role reaches for it or its owner deletes, truncates or rewrites a row, then it is refused, and applying 0009 again takes a wrong grant back', async t => {
    const { db, acme } = await project(t);
    await choose(db, acme, await save(db, acme));
    const table = 'threatlint_private.organization_models';
    for (const role of [ANON_ROLE, personRole(ALICE), GATEWAY_ROLE])
      await assert.rejects(runAs(db, role, `SELECT * FROM ${table}`), /permission denied/);
    await assert.rejects(db.query(`DELETE FROM ${table}`), /hard_delete_refused/);
    await assert.rejects(db.query(`TRUNCATE ${table}`), /hard_delete_refused/);
    await assert.rejects(db.query(`UPDATE ${table} SET set_by = set_by`), /append_only/);
    await assert.rejects(
      call(db, ANON_ROLE, 'organization_model', { p_org: acme }),
      /permission denied/,
    );
    await assert.rejects(
      call(db, personRole(ALICE), 'gw_organization_model', { p_actor: 1000001, p_org: acme }),
      /permission denied/,
    );
    await db.query(`GRANT SELECT ON ${table} TO authenticated`);
    await db.query('GRANT EXECUTE ON FUNCTION public.threatlint_organization_model(text) TO anon');
    await db.migrate('0009');
    const [held] = await rowsOf(
      db,
      `SELECT has_table_privilege('authenticated', '${table}', 'SELECT') AS tbl,
         has_function_privilege('anon', 'public.threatlint_organization_model(text)', 'EXECUTE') AS fn`,
    );
    assert.deepEqual(held, { tbl: false, fn: false });
  });
});
