'use strict';

/**
 * The connections and settings of an organization: migration 0005
 * (deploy/supabase/migrations/0005_threatlint_organization_data.sql) over 0001 to 0004 on a real
 * PostgreSQL server, checked against deploy/supabase/organizations-contract.md, section 11. The
 * database, the people and the two entrances are those of shared-library-orgs-rls.test.cjs, whose
 * header says how each acts: a person as PostgREST runs their request, the web gateway as its role.
 *
 * Alice is Acme's administrator, Bob an analyst, Carol a viewer and octocat invited but not in yet;
 * Dave is Beta's administrator and a stranger in Acme. Secrets are sealed here with the real codec
 * and a key of the test, as the function outside the database will do it.
 *
 * Opt-in like that suite: skipped unless THREATLINT_TEST_DATABASE_URL names a loopback server.
 */
const { describe, it } = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createRecordCodec } = require('../lib/organization-records/codec.cjs');
const {
  ORGANIZATION_PROVIDERS,
  addressFields,
  boundFields,
  databaseKind,
  sealBinding,
} = require('../lib/organization-data/integration-providers.cjs');
const { ORGANIZATION_SETTINGS } = require('../lib/organization-data/settings.cjs');
const {
  supabaseDatabase,
  migrationSql,
  personRole,
  transaction,
  runAs,
  addGithubPerson,
  SKIP,
  GATEWAY_ROLE,
  ANON_ROLE,
} = require('./helpers/supabase-pg.cjs');
const { readmeStatements, runAsOwner } = require('./helpers/owner-readme.cjs');

const MIGRATIONS = Object.freeze(['0001', '0002', '0003', '0004', '0005']);
const person = (n, githubId, login) =>
  Object.freeze({
    userId: `${String(n).repeat(8)}-${String(n).repeat(4)}-4${String(n).repeat(3)}-8${String(n).repeat(3)}-${String(n).repeat(12)}`,
    githubId,
    login,
    name: login,
    email: `${login}@example.com`,
  });
const ALICE = person(1, 1000001, 'alice');
const BOB = person(2, 1000002, 'bob');
const CAROL = person(3, 1000003, 'carol');
const DAVE = person(4, 1000004, 'dave');
const OCTOCAT = person(5, 583231, 'octocat');
const MANAGED = person(8, 1000008, 'mona-cat_octo');

const TABLES = Object.freeze([
  'integration_fields',
  'integration_revisions',
  'integration_secret_receipts',
  'integration_secrets',
  'integrations',
  'organization_setting_items',
  'organization_settings',
]);
/** The two tables whose rows change: the pointer to the current revision, and an end. */
const CHANGING = new Set(['integrations', 'integration_secrets']);
const TYPES = Object.freeze({
  p_org: 'text',
  p_integration: 'uuid',
  p_revision: 'integer',
  p_connection: 'jsonb',
  p_secrets: 'jsonb',
  p_purpose: 'text',
  p_name: 'text',
  p_value: 'jsonb',
  p_from: 'bigint',
  p_role: 'text',
  p_github_id: 'bigint',
  p_login: 'text',
  p_request: 'uuid',
});
const ENTRY_KEYS = [
  'changedAt',
  'changedBy',
  'createdAt',
  'createdBy',
  'destinationChangedAt',
  'destinationChangedBy',
  'enabled',
  'fields',
  'id',
  'isDefault',
  'kind',
  'name',
  'provider',
  'revision',
  'secrets',
];

// ── Calls ────────────────────────────────────────────────────────────────────

/** public.threatlint_<name> as a person, each argument named as PostgREST passes it. */
async function desk(db, who, name, args = {}, prefix = '', params = []) {
  const list = Object.keys(args).map(
    (key, n) => `${key} => $${params.length + n + 1}::${TYPES[key]}`,
  );
  const actor = params.length ? ['p_actor => $1::bigint'] : [];
  const values = Object.entries(args).map(([key, value]) =>
    TYPES[key] === 'jsonb' ? JSON.stringify(value) : value,
  );
  const { rows } = await runAs(
    db,
    who.userId ? personRole(who) : who,
    `SELECT public.threatlint_${prefix}${name}(${[...actor, ...list].join(', ')}) AS result`,
    [...params, ...values],
  );
  return rows[0].result;
}
/** public.threatlint_gw_<name> as the web gateway, for the person. */
const gate = (db, who, name, args) => desk(db, GATEWAY_ROLE, name, args, 'gw_', [who.githubId]);
const ENTRANCES = Object.freeze({ desktop: desk, gateway: gate });

const refusal = (state, code) => error => {
  assert.equal(error.code, state, error.message);
  assert.ok(String(error.message).startsWith(`${code}:`), `expected ${code}: ${error.message}`);
  return true;
};
const NOT_MEMBER = refusal('42501', 'not_member');
const NOT_ACCEPTED = refusal('42501', 'not_accepted');
const FORBIDDEN = refusal('42501', 'forbidden');
const INVALID = refusal('P0001', 'invalid');
const NOT_FOUND = refusal('P0001', 'not_found');
const LIMIT = refusal('P0001', 'limit');
const SUSPENDED = refusal('P0001', 'suspended');
const conflictBy = login => error =>
  refusal('P0001', 'conflict')(error) && (assert.match(error.message, new RegExp(login)), true);

const all = async (db, sql, params = []) => (await db.query(sql, params)).rows;
const one = async (db, sql, params = []) => (await all(db, sql, params))[0] ?? null;
const events = (db, kinds) =>
  all(
    db,
    `SELECT kind, actor::int, integration_id AS integration, reason, count
     FROM threatlint_private.events WHERE kind = ANY ($1) ORDER BY id`,
    [kinds],
  );
const settingsNumber = async (db, org) =>
  Number(
    (
      await one(
        db,
        `SELECT number FROM threatlint_private.organization_changes
         WHERE org_id = $1 AND change_group = 'settings'`,
        [org],
      )
    )?.number ?? 0,
  );
const configure = (db, column, value) =>
  db.query(`UPDATE threatlint_private.settings SET ${column} = $1`, [value]);

// ── Sealing ──────────────────────────────────────────────────────────────────

const codec = createRecordCodec({ key: crypto.randomBytes(32) });
const sealed = (organization, integration, { provider, fields }, name, text = 'secret') =>
  codec.seal(text, sealBinding({ organization, integration, provider, name, fields }));
const anySealed = () => codec.seal('secret', 'anything');

const jira = (values = {}, fields = {}) => ({
  provider: 'jira',
  name: 'Jira',
  enabled: true,
  isDefault: false,
  ...values,
  fields: {
    baseUrl: 'https://acme.atlassian.net',
    username: 'bot@example.com',
    project: 'SEC',
    issueType: 'Task',
    ...fields,
  },
});
/** Saves a connection as Alice: its entry. secret: the text of a token to seal with it. */
async function save(db, org, connection, { id = crypto.randomUUID(), from = 0, secret } = {}) {
  return desk(db, ALICE, 'save_integration', {
    p_org: org,
    p_integration: id,
    p_revision: from,
    p_connection: connection,
    p_secrets: secret ? { token: sealed(org, id, connection, 'token', secret) } : {},
  });
}

/** A project with Acme and Beta: { db, acme, beta }. */
async function project(t) {
  const db = await supabaseDatabase(t, { migrations: MIGRATIONS });
  for (const each of [ALICE, BOB, CAROL, DAVE, OCTOCAT, MANAGED]) {
    await addGithubPerson(db, each);
    await desk(db, each, 'sync_me');
  }
  const create = async (who, name) =>
    (await desk(db, who, 'create_organization', { p_name: name, p_request: crypto.randomUUID() }))
      .id;
  const acme = await create(ALICE, 'Acme');
  const beta = await create(DAVE, 'Beta');
  const add = (who, role) =>
    desk(db, ALICE, 'add_member', {
      p_org: acme,
      p_github_id: who.githubId,
      p_login: who.login,
      p_name: who.name,
      p_role: role,
    });
  for (const [who, role] of [
    [BOB, 'analyst'],
    [CAROL, 'viewer'],
  ]) {
    await add(who, role);
    await desk(db, who, 'accept_organization', { p_org: acme });
  }
  await add(OCTOCAT, 'administrator');
  return { db, acme, beta, add };
}

/** Every operation of 0005 on one connection, with arguments that would do something. */
const operations = (org, id, from) => ({
  integrations: { p_org: org },
  save_integration: {
    p_org: org,
    p_integration: id,
    p_revision: from,
    p_connection: jira({ name: 'Changed' }),
    p_secrets: {},
  },
  remove_integration: { p_org: org, p_integration: id },
  set_default_integration: { p_org: org, p_integration: id },
  integration_history: { p_org: org, p_integration: id },
  use_integration: { p_org: org, p_integration: id, p_purpose: 'review' },
  received_secrets: { p_org: org },
  organization_settings: { p_org: org },
  set_setting: { p_org: org, p_name: 'report_footer', p_value: 'Footer', p_from: null },
});
const READS = ['integrations', 'integration_history', 'organization_settings'];

/** Everything 0005 keeps, for "nothing changed". */
async function contents(db) {
  const kept = {};
  for (const table of [...TABLES, 'events', 'organization_changes'])
    kept[table] = await all(
      db,
      `SELECT to_jsonb(r)::text AS row FROM threatlint_private.${table} r ORDER BY 1`,
    );
  return kept;
}

describe('Feature: an organization’s connections and settings (0005)', { skip: SKIP }, () => {
  describe('Rule: every member reads the configuration, only administrators change it', () => {
    for (const [entrance, act] of Object.entries(ENTRANCES)) {
      it(`Scenario: Given the ${entrance} entrance when each role calls each function then a viewer and an analyst read, only an analyst also uses, and every change is refused`, async t => {
        const { db, acme } = await project(t);
        const { id } = await save(db, acme, jira(), { secret: 'token-1' });
        const allowed = { [BOB.login]: [...READS, 'use_integration'], [CAROL.login]: READS };
        for (const who of [BOB, CAROL])
          for (const [name, args] of Object.entries(operations(acme, id, 1))) {
            if (allowed[who.login].includes(name)) await act(db, who, name, args);
            else {
              const before = await contents(db);
              await assert.rejects(act(db, who, name, args), FORBIDDEN, `${who.login} ${name}`);
              assert.deepEqual(await contents(db), before, `${who.login} ${name}`);
            }
          }
        for (const [name, args] of Object.entries(operations(acme, id, 1)))
          await assert.rejects(act(db, OCTOCAT, name, args), NOT_ACCEPTED, name);
      });

      it(`Scenario: Given the ${entrance} entrance when a stranger names Acme or an organization that never was then both refusals are the same, and Acme’s connection named in their own organization is not there`, async t => {
        const { db, acme, beta } = await project(t);
        const { id } = await save(db, acme, jira(), { secret: 'token-1' });
        const nobody = `org_${'0'.repeat(32)}`;
        const before = await contents(db);
        for (const name of Object.keys(operations(acme, id, 1))) {
          const said = [];
          for (const org of [acme, nobody])
            await assert.rejects(act(db, DAVE, name, operations(org, id, 1)[name]), error => {
              said.push(error.message);
              return NOT_MEMBER(error);
            });
          assert.equal(said[0], said[1], name);
        }
        for (const name of [
          'save_integration',
          'remove_integration',
          'set_default_integration',
          'integration_history',
          'use_integration',
        ])
          await assert.rejects(act(db, DAVE, name, operations(beta, id, 1)[name]), NOT_FOUND, name);
        await assert.rejects(
          act(db, DAVE, 'save_integration', operations(beta, id, 0).save_integration),
          INVALID,
        );
        assert.deepEqual(await contents(db), before);
        assert.deepEqual((await act(db, DAVE, 'integrations', { p_org: beta })).integrations, []);
      });

      it(`Scenario: Given the ${entrance} entrance when an administrator saves, reads, sets a default, uses, sets a setting and removes then every member sees the same`, async t => {
        const { db, acme } = await project(t);
        const id = crypto.randomUUID();
        const connection = jira();
        const saved = await act(db, ALICE, 'save_integration', {
          p_org: acme,
          p_integration: id,
          p_revision: 0,
          p_connection: connection,
          p_secrets: { token: sealed(acme, id, connection, 'token', 'token-1') },
        });
        assert.deepEqual(Object.keys(saved).sort(), ENTRY_KEYS);
        const { createdAt, changedAt, secrets, ...rest } = saved;
        const alice = { githubId: ALICE.githubId, login: 'alice' };
        assert.deepEqual(rest, {
          id,
          provider: 'jira',
          kind: 'tracker',
          name: 'Jira',
          enabled: true,
          isDefault: false,
          revision: 1,
          fields: connection.fields,
          createdBy: alice,
          changedBy: alice,
          destinationChangedBy: null,
          destinationChangedAt: null,
        });
        assert.equal(createdAt, changedAt);
        assert.deepEqual(secrets, { token: { setBy: alice, setAt: changedAt } });

        assert.equal(
          (await act(db, ALICE, 'set_default_integration', { p_org: acme, p_integration: id }))
            .isDefault,
          true,
        );
        const footer = await act(db, ALICE, 'set_setting', {
          p_org: acme,
          p_name: 'report_footer',
          p_value: 'Acme internal',
          p_from: null,
        });
        assert.equal(footer.value, 'Acme internal');
        const lists = [];
        for (const who of [ALICE, BOB, CAROL]) {
          const { memberSince, ...list } = await act(db, who, 'integrations', { p_org: acme });
          assert.ok(!Number.isNaN(Date.parse(memberSince)));
          lists.push([list, await act(db, who, 'organization_settings', { p_org: acme })]);
        }
        assert.deepEqual(lists[1], lists[0]);
        assert.deepEqual(lists[2], lists[0]);
        assert.equal(lists[0][0].change, 3);
        assert.deepEqual(lists[0][1], { change: 3, settings: { report_footer: footer } });

        const used = await act(db, BOB, 'use_integration', {
          p_org: acme,
          p_integration: id,
          p_purpose: 'review',
        });
        assert.deepEqual(used.fields, connection.fields);
        assert.equal(
          codec.open(
            used.secrets.token,
            sealBinding({
              organization: acme,
              integration: id,
              provider: used.provider,
              name: 'token',
              fields: used.fields,
            }),
          ),
          'token-1',
        );
        assert.deepEqual(
          await act(db, ALICE, 'remove_integration', { p_org: acme, p_integration: id }),
          { id },
        );
        assert.deepEqual((await act(db, CAROL, 'integrations', { p_org: acme })).integrations, []);
        assert.equal(await settingsNumber(db, acme), 4);
      });
    }

    it('Scenario: Given the API roles when they reach for the tables, the private functions or each other’s entrance then permission is denied', async t => {
      const { db, acme } = await project(t);
      const denied = error => (assert.equal(error.code, '42501', error.message), true);
      for (const who of [ANON_ROLE, personRole(ALICE), GATEWAY_ROLE])
        for (const table of TABLES)
          for (const sql of [
            `SELECT * FROM threatlint_private.${table}`,
            `DELETE FROM threatlint_private.${table}`,
          ])
            await assert.rejects(runAs(db, who, sql), denied, `${who.role} ${sql}`);
      for (const [name, args] of Object.entries(operations(acme, crypto.randomUUID(), 0))) {
        await assert.rejects(desk(db, ANON_ROLE, name, args), denied, name);
        await assert.rejects(desk(db, GATEWAY_ROLE, name, args), denied, name);
        await assert.rejects(desk(db, ALICE, name, args, 'gw_', [ALICE.githubId]), denied, name);
      }
    });
  });

  describe('Rule: a save names the revision it started from', () => {
    it('Scenario: Given two administrators who opened the same revision when the second saves then the save is refused with who changed it, and nothing is lost', async t => {
      const { db, acme, add } = await project(t);
      await add(MANAGED, 'administrator');
      await desk(db, MANAGED, 'accept_organization', { p_org: acme });
      const { id } = await save(db, acme, jira(), { secret: 'token-1' });
      const args = operations(acme, id, 1).save_integration;
      assert.equal((await desk(db, MANAGED, 'save_integration', args)).revision, 2);
      const before = await contents(db);
      await assert.rejects(desk(db, ALICE, 'save_integration', args), conflictBy('@mona-cat_octo'));
      for (const revision of [0, 3])
        await assert.rejects(
          desk(db, ALICE, 'save_integration', { ...args, p_revision: revision }),
          conflictBy('@mona-cat_octo'),
        );
      assert.deepEqual(await contents(db), before);

      await desk(db, MANAGED, 'remove_integration', { p_org: acme, p_integration: id });
      for (const revision of [0, 2])
        await assert.rejects(
          desk(db, ALICE, 'save_integration', { ...args, p_revision: revision }),
          NOT_FOUND,
        );
    });

    it('Scenario: Given two saves of one revision at the same moment when both run then one waits for the other and is refused', async t => {
      const { db, acme } = await project(t);
      const { id } = await save(db, acme, jira());
      const args = operations(acme, id, 1).save_integration;
      const outcomes = await Promise.allSettled([
        desk(db, ALICE, 'save_integration', args),
        desk(db, ALICE, 'save_integration', args),
      ]);
      assert.deepEqual(outcomes.map(({ status }) => status).sort(), ['fulfilled', 'rejected']);
      conflictBy('@alice')(outcomes.find(({ reason }) => reason).reason);
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.integration_revisions'))
          .n,
        2,
      );
    });

    it('Scenario: Given a setting when it is saved from an older entry then it is refused with who changed it, and a cleared one keeps its history', async t => {
      const { db, acme } = await project(t);
      const set = (value, from) =>
        desk(db, ALICE, 'set_setting', {
          p_org: acme,
          p_name: 'allowed_models',
          p_value: value,
          p_from: from,
        });
      const first = await set(['model-b', 'model-a', 'model-a'], null);
      assert.deepEqual(first.value, ['model-a', 'model-b']);
      await assert.rejects(set(['model-c'], null), conflictBy('@alice'));
      await assert.rejects(set(['model-c'], first.id + 1), conflictBy('@alice'));
      const cleared = await set(null, first.id);
      assert.equal(cleared.value, null);
      assert.deepEqual(
        (await desk(db, BOB, 'organization_settings', { p_org: acme })).settings.allowed_models,
        cleared,
      );
      assert.equal(
        (await one(db, 'SELECT count(*)::int AS n FROM threatlint_private.organization_settings'))
          .n,
        2,
      );
    });
  });

  describe('Rule: only sealed secrets are saved, and nothing shows one', () => {
    it('Scenario: Given a plain or badly formed secret, or one in the name of a field, when it is saved then it is refused and no refusal repeats it', async t => {
      const { db, acme } = await project(t);
      const marker = 'MARKER-plain-secret-0123456789abcdef0123456789abcdef';
      const id = crypto.randomUUID();
      const attempt = (connection, secrets) =>
        desk(db, ALICE, 'save_integration', {
          p_org: acme,
          p_integration: id,
          p_revision: 0,
          p_connection: connection,
          p_secrets: secrets,
        });
      const before = await contents(db);
      const short = `v1:00000000:${Buffer.alloc(27).toString('base64')}`;
      for (const [connection, secrets] of [
        [jira(), { token: marker }],
        [jira(), { token: `v1:0123abcd:${marker}` }],
        [jira(), { token: short }],
        [jira(), { token: `${anySealed()}\n${marker}` }],
        [jira(), { token: { value: marker } }],
        [jira(), { token: '' }],
        [jira(), { password: anySealed() }],
        [jira(), { [marker]: anySealed() }],
        [jira(), [marker]],
        ...['token', 'password', 'privateKey', 'clientSecret', 'apiKey', 'apikey'].map(name => [
          jira({}, { [name]: marker }),
          {},
        ]),
        // A name of the provider's own is the only one there is: a secret has no other to hide under,
        // and an address none that nobody bound the secret to.
        ...['accessToken', 'secret', 'passwd', 'tokenParameter', 'serverUrl', marker].map(name => [
          jira({}, { [name]: marker }),
          {},
        ]),
        [jira({ token: marker }), {}],
        [jira({}, { username: { token: marker } }), {}],
        ...[
          `https://u:${marker}@acme.example`,
          `HTTPS://${marker}@acme.example/a`,
          ` https://u:${marker}@acme.example`,
          `https:/u:${marker}@acme.example`,
        ].map(baseUrl => [jira({}, { baseUrl }), {}]),
      ])
        await assert.rejects(attempt(connection, secrets), error => {
          assert.ok(!JSON.stringify({ ...error, message: error.message }).includes(marker));
          return INVALID(error);
        });
      assert.deepEqual(await contents(db), before);
    });

    it('Scenario: Given the project owner when a row is written by hand then the checks still refuse a plain secret and a field named like one', async t => {
      const { db, acme } = await project(t);
      const { id } = await save(db, acme, jira());
      const check = name => error => (assert.equal(error.constraint, name, error.message), true);
      await assert.rejects(
        db.query(
          `INSERT INTO threatlint_private.integration_secrets (integration_id, name, ciphertext, set_by)
           VALUES ($1, 'token', 'plain', 1)`,
          [id],
        ),
        check('integration_secrets_sealed_check'),
      );
      for (const name of ['token', 'password', 'privateKey', 'clientSecret', 'apiKey'])
        await assert.rejects(
          db.query(
            `INSERT INTO threatlint_private.integration_fields (integration_id, revision, name, value)
             VALUES ($1, 1, $2, 'plain')`,
            [id, name],
          ),
          check('integration_fields_name_check'),
        );
    });

    it('Scenario: Given a saved and a replaced secret when every answer, event and refusal is searched then no ciphertext is there but in the answer of a use, and an ended one is gone', async t => {
      const { db, acme } = await project(t);
      const id = crypto.randomUUID();
      const connection = jira();
      const texts = [1, 2].map(n => sealed(acme, id, connection, 'token', `token-${n}`));
      const answers = [];
      for (const [from, token] of texts.entries())
        answers.push(
          await desk(db, ALICE, 'save_integration', {
            p_org: acme,
            p_integration: id,
            p_revision: from,
            p_connection: connection,
            p_secrets: { token },
          }),
        );
      const used = await desk(db, BOB, 'use_integration', operations(acme, id, 2).use_integration);
      assert.deepEqual(used.secrets, { token: texts[1] });
      for (const name of READS)
        answers.push(await desk(db, ALICE, name, operations(acme, id, 2)[name]));
      answers.push(await all(db, 'SELECT * FROM threatlint_private.events'));
      for (const text of texts) assert.ok(!JSON.stringify(answers).includes(text));
      assert.deepEqual(
        await all(
          db,
          `SELECT ciphertext, end_reason, ended_by::int FROM threatlint_private.integration_secrets
           ORDER BY set_at`,
        ),
        [
          { ciphertext: null, end_reason: 'replaced', ended_by: ALICE.githubId },
          { ciphertext: texts[1], end_reason: null, ended_by: null },
        ],
      );
    });
  });

  describe('Rule: a secret goes only where it was entered for', () => {
    it('Scenario: Given the table of providers in the code and in the database when they are compared then they are the same', async t => {
      const db = await supabaseDatabase(t, { migrations: MIGRATIONS });
      for (const provider of ORGANIZATION_PROVIDERS)
        assert.deepEqual(
          (await one(db, 'SELECT threatlint_private.integration_provider($1) AS p', [provider.id]))
            .p,
          {
            kind: databaseKind(provider),
            fields: provider.fields.map(({ name }) => name),
            address: addressFields(provider.id),
            secrets: Object.fromEntries(
              provider.secrets.map(({ name }) => [name, [...boundFields(provider.id, name)]]),
            ),
          },
          provider.id,
        );
      const known = migrationSql('0005').match(/^ {4}\('[a-z-]+',/gm).length;
      assert.equal(known, ORGANIZATION_PROVIDERS.length, 'and the database knows no other');
      assert.equal(
        (await one(db, "SELECT threatlint_private.integration_provider('other') AS p")).p,
        null,
      );
    });

    it('Scenario: Given the settings in the code and in the database when their names are compared then they are the same', async t => {
      const db = await supabaseDatabase(t, { migrations: MIGRATIONS });
      const { names } = await one(
        db,
        'SELECT threatlint_private.organization_setting_names() AS names',
      );
      assert.deepEqual(names, [...ORGANIZATION_SETTINGS.map(({ name }) => name)]);
    });

    it('Scenario: Given each secret of each provider when a field it is bound to changes then a save ends it, a change in the table leaves it unreadable, and a field it is not bound to keeps it', async t => {
      const { db, acme } = await project(t);
      await configure(db, 'integrations_per_org', 1000);
      await configure(db, 'config_changes_per_org_per_day', 1000);
      await db.query(
        `ALTER TABLE threatlint_private.integration_fields
         DISABLE TRIGGER integration_fields_append_only`,
      );
      for (const provider of ORGANIZATION_PROVIDERS)
        for (const { name } of provider.secrets) {
          const bound = boundFields(provider.id, name);
          const address = addressFields(provider.id);
          const isUrl = field => provider.fields.find(each => each.name === field).type === 'url';
          const valueOf = (field, word) => (isUrl(field) ? `https://${word}.example` : word);
          const fields = Object.fromEntries(bound.map(field => [field, valueOf(field, 'old')]));
          const free = provider.fields.find(field => !bound.includes(field.name))?.name;
          const connection = {
            provider: provider.id,
            name: provider.label,
            enabled: true,
            isDefault: false,
            fields,
          };
          const put = async (id, from, changed, secrets = {}) =>
            desk(db, ALICE, 'save_integration', {
              p_org: acme,
              p_integration: id,
              p_revision: from,
              p_connection: { ...connection, fields: changed },
              p_secrets: secrets,
            });
          const opened = async id => {
            const used = await desk(
              db,
              ALICE,
              'use_integration',
              operations(acme, id).use_integration,
            );
            return codec.open(
              used.secrets[name],
              sealBinding({
                organization: acme,
                integration: id,
                provider: used.provider,
                name,
                fields: used.fields,
              }),
            );
          };
          const id = crypto.randomUUID();
          await put(id, 0, fields, { [name]: sealed(acme, id, connection, name) });
          const renamed = await put(id, 1, { ...fields, ...(free && { [free]: 'not bound' }) });
          assert.equal(renamed.destinationChangedAt, null, `${provider.id} ${name}`);
          assert.equal(await opened(id), 'secret', `${provider.id} ${name}`);
          let revision = 2;
          for (const field of bound) {
            const what = `${provider.id} ${name} ${field}`;
            await db.query(
              `UPDATE threatlint_private.integration_fields SET value = 'elsewhere'
               WHERE integration_id = $1 AND revision = $2 AND name = $3`,
              [id, revision, field],
            );
            await assert.rejects(opened(id), /could not be read/, what);
            await db.query(
              `UPDATE threatlint_private.integration_fields SET value = $4
               WHERE integration_id = $1 AND revision = $2 AND name = $3`,
              [id, revision, field, fields[field]],
            );
            assert.equal(await opened(id), 'secret', what);
            // Changed, and also taken away.
            for (const changed of [
              { ...fields, [field]: valueOf(field, 'elsewhere') },
              { ...fields },
            ]) {
              if (changed[field] === fields[field]) delete changed[field];
              const moved = await put(id, revision++, changed);
              assert.deepEqual(moved.secrets, {}, what);
              const told = moved.destinationChangedAt === moved.changedAt;
              assert.equal(told, address.includes(field), what);
              const back = await put(id, revision++, fields, {
                [name]: sealed(acme, id, connection, name),
              });
              assert.deepEqual(Object.keys(back.secrets), [name], what);
            }
          }
        }
      assert.deepEqual(
        await all(
          db,
          `SELECT DISTINCT end_reason FROM threatlint_private.integration_secrets
           WHERE ended_at IS NOT NULL`,
        ),
        [{ end_reason: 'destination' }],
      );
    });

    it('Scenario: Given a ciphertext copied to another connection or organization when it is used there then it does not open', async t => {
      const { db, acme, beta } = await project(t);
      const { id } = await save(db, acme, jira(), { secret: 'token-1' });
      const args = operations(acme, id).use_integration;
      const { secrets } = await desk(db, ALICE, 'use_integration', args);
      for (const [who, org] of [
        [ALICE, acme],
        [DAVE, beta],
      ]) {
        const copy = crypto.randomUUID();
        await desk(db, who, 'save_integration', {
          p_org: org,
          p_integration: copy,
          p_revision: 0,
          p_connection: jira(),
          p_secrets: secrets,
        });
        const used = await desk(db, who, 'use_integration', {
          ...args,
          p_org: org,
          p_integration: copy,
        });
        assert.throws(
          () =>
            codec.open(
              used.secrets.token,
              sealBinding({ ...used, organization: org, integration: copy, name: 'token' }),
            ),
          /could not be read/,
        );
      }
    });

    it('Scenario: Given an unknown provider or another provider for a saved connection when it is saved then it is refused', async t => {
      const { db, acme } = await project(t);
      for (const provider of ['unknown', 'servicenow-avit', '', 'JIRA'])
        await assert.rejects(save(db, acme, jira({ provider })), INVALID, provider);
      const { id } = await save(db, acme, jira());
      await assert.rejects(save(db, acme, jira({ provider: 'gitlab' }), { id, from: 1 }), INVALID);
    });
  });

  describe('Rule: a use is recorded, and by whose computer', () => {
    it('Scenario: Given an analyst who uses a connection often when the events are read then there is one an hour for each person and connection, and one receipt for each secret', async t => {
      const { db, acme } = await project(t);
      const first = await save(db, acme, jira(), { secret: 'token-1' });
      const second = await save(db, acme, jira({ name: 'Second' }), { secret: 'token-2' });
      const use = (who, id, act = desk) =>
        act(db, who, 'use_integration', { p_org: acme, p_integration: id, p_purpose: 'review' });
      await Promise.all([1, 2, 3, 4].map(() => use(BOB, first.id)));
      await use(BOB, second.id);
      await use(ALICE, first.id);
      const event = (who, id) => ({
        kind: 'credential_used',
        actor: who.githubId,
        integration: id,
        reason: 'review',
        count: null,
      });
      const expected = [event(BOB, first.id), event(BOB, second.id), event(ALICE, first.id)];
      assert.deepEqual(await events(db, ['credential_used']), expected);

      // An hour later (the row is moved back as the project owner) it is written again.
      await db.query('ALTER TABLE threatlint_private.events DISABLE TRIGGER events_append_only');
      await db.query(
        `UPDATE threatlint_private.events SET at = at - interval '61 minutes'
         WHERE kind = 'credential_used' AND integration_id = $1 AND actor = $2`,
        [first.id, BOB.githubId],
      );
      await use(BOB, first.id);
      assert.deepEqual(await events(db, ['credential_used']), [...expected, event(BOB, first.id)]);

      const receipts = () =>
        all(
          db,
          `SELECT r.github_id::int AS person, s.integration_id AS integration
           FROM threatlint_private.integration_secret_receipts r
             JOIN threatlint_private.integration_secrets s ON s.id = r.secret_id
           ORDER BY r.received_at, r.github_id`,
        );
      const received = [
        { person: BOB.githubId, integration: first.id },
        { person: BOB.githubId, integration: second.id },
        { person: ALICE.githubId, integration: first.id },
      ];
      assert.deepEqual(await receipts(), received);
      // The gateway keeps the secret on the server.
      await use(ALICE, second.id, gate);
      assert.deepEqual(await receipts(), received);
      assert.equal((await events(db, ['credential_used'])).length, 5);
    });

    it('Scenario: Given a viewer, a connection without a secret, one that is off and a bad purpose when it is used then nothing is recorded, and one that is off is only tested', async t => {
      const { db, acme } = await project(t);
      const bare = await save(db, acme, jira());
      const off = await save(db, acme, jira({ enabled: false }), { secret: 'token-1' });
      const use = (who, id, purpose = 'review') =>
        desk(db, who, 'use_integration', { p_org: acme, p_integration: id, p_purpose: purpose });
      assert.deepEqual((await use(BOB, bare.id)).secrets, {});
      await assert.rejects(use(CAROL, off.id), FORBIDDEN);
      await assert.rejects(use(BOB, off.id), INVALID);
      for (const purpose of [null, '', 'Review', 'a secret text', 'x'.repeat(41)])
        await assert.rejects(use(BOB, bare.id, purpose), INVALID);
      assert.deepEqual(await events(db, ['credential_used']), []);
      assert.deepEqual(Object.keys((await use(BOB, off.id, 'test')).secrets), ['token']);
    });
  });

  describe('Rule: a use, a removal and another use never pass each other', () => {
    /** One call in a transaction that stays open: { pid, answer, end(commit) }. */
    async function held(db, who, name, args) {
      const request = await transaction(db, who.githubId ? personRole(who) : who);
      db.beforeDrop.push(() => request.end(false));
      const actor = who === GATEWAY_ROLE ? 'gw_' : '';
      const keys = Object.keys(args);
      const answer = request.client.query(
        `SELECT public.threatlint_${actor}${name}(${keys
          .map((key, n) => `${key} => $${n + 1}::${TYPES[key] ?? 'bigint'}`)
          .join(', ')})`,
        Object.values(args),
      );
      return { ...request, answer };
    }
    /** Whether the backend pid comes to wait for a lock before its answer is there. */
    async function waits(db, { pid, answer }) {
      let answered = false;
      const done = () => {
        answered = true;
      };
      answer.then(done, done);
      while (!answered) {
        const row = await one(db, 'SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1', [
          pid,
        ]);
        if (row?.wait_event_type === 'Lock') return true;
        await delay(25);
      }
      return false;
    }

    it('Scenario: Given an analyst whose use has not ended when an administrator removes them, or the connection, then the removal waits, and the next use is refused', async t => {
      const { db, acme } = await project(t);
      for (const [name, args, refused] of [
        ['remove_integration', id => ({ p_org: acme, p_integration: id }), NOT_FOUND],
        ['remove_member', () => ({ p_org: acme, p_github_id: BOB.githubId }), NOT_MEMBER],
      ]) {
        const { id } = await save(db, acme, jira(), { secret: 'token-1' });
        const use = { p_org: acme, p_integration: id, p_purpose: 'review' };
        const using = await held(db, BOB, 'use_integration', use);
        await using.answer;
        const removing = await held(db, ALICE, name, args(id));
        assert.equal(await waits(db, removing), true, name);
        await using.end(true);
        await removing.answer;
        await removing.end(true);
        await assert.rejects(desk(db, BOB, 'use_integration', use), refused, name);
      }
    });

    it('Scenario: Given two uses through the web at the same moment when the second starts before the first has ended then it waits, and there is one event', async t => {
      const { db, acme } = await project(t);
      const { id } = await save(db, acme, jira(), { secret: 'token-1' });
      const args = {
        ...{ p_actor: BOB.githubId, p_org: acme, p_integration: id, p_purpose: 'review' },
      };
      const first = await held(db, GATEWAY_ROLE, 'use_integration', args);
      await first.answer;
      const second = await held(db, GATEWAY_ROLE, 'use_integration', args);
      assert.equal(await waits(db, second), true);
      await first.end(true);
      await second.answer;
      await second.end(true);
      assert.equal((await events(db, ['credential_used'])).length, 1);
    });
  });

  describe('Rule: the history says who changed what', () => {
    it('Scenario: Given a connection that was added, moved, given a new token, made the default and removed when any member reads its history then each step is there, newest first, without a secret', async t => {
      const { db, acme } = await project(t);
      const { id } = await save(db, acme, jira(), { secret: 'token-1' });
      await save(db, acme, jira({ name: 'Tickets' }, { project: 'OPS' }), { id, from: 1 });
      await save(db, acme, jira({ name: 'Tickets', isDefault: true }, { project: 'OPS' }), {
        id,
        from: 2,
        secret: 'token-2',
      });
      await save(db, acme, jira({ name: 'Tickets' }, { project: 'OPS' }), {
        id,
        from: 3,
        secret: 'token-3',
      });
      await desk(db, ALICE, 'remove_integration', { p_org: acme, p_integration: id });
      const history = await desk(db, CAROL, 'integration_history', {
        p_org: acme,
        p_integration: id,
      });
      assert.deepEqual([history.id, history.provider, history.name], [id, 'jira', 'Tickets']);
      for (const { at, by } of history.entries) {
        assert.ok(!Number.isNaN(Date.parse(at)));
        assert.deepEqual(by, { githubId: ALICE.githubId, login: 'alice' });
      }
      const from = (field, before, to) => ({ field, from: before, to });
      assert.deepEqual(
        history.entries.map(({ at: _at, by: _by, ...entry }) => entry),
        [
          { kind: 'removed' },
          { kind: 'secret_ended', secret: 'token', reason: 'removed' },
          { kind: 'default_cleared' },
          { kind: 'secret_set', secret: 'token', replaced: true },
          { kind: 'saved', revision: 4, changes: [] },
          { kind: 'default_set' },
          { kind: 'secret_set', secret: 'token', replaced: false },
          { kind: 'saved', revision: 3, changes: [] },
          { kind: 'secret_ended', secret: 'token', reason: 'destination' },
          {
            kind: 'saved',
            revision: 2,
            changes: [from('name', 'Jira', 'Tickets'), from('project', 'SEC', 'OPS')],
          },
          { kind: 'secret_set', secret: 'token', replaced: false },
          {
            kind: 'saved',
            revision: 1,
            changes: [
              from('baseUrl', null, 'https://acme.atlassian.net'),
              from('enabled', null, true),
              from('issueType', null, 'Task'),
              from('name', null, 'Jira'),
              from('project', null, 'SEC'),
              from('username', null, 'bot@example.com'),
            ],
          },
        ],
      );
      const event = (kind, reason = null, count = null) => ({
        kind,
        actor: ALICE.githubId,
        integration: id,
        reason,
        count,
      });
      assert.deepEqual(
        (
          await events(db, [
            ...new Set(
              (await all(db, 'SELECT kind FROM threatlint_private.events')).map(row => row.kind),
            ),
          ])
        ).filter(row => row.integration),
        [
          event('integration_saved', null, 1),
          event('integration_secret_set', 'token'),
          event('integration_saved', null, 2),
          event('integration_secret_ended', 'token'),
          event('integration_saved', null, 3),
          event('integration_secret_set', 'token'),
          event('integration_default_set'),
          event('integration_saved', null, 4),
          event('integration_secret_set', 'token'),
          event('integration_default_cleared'),
          event('integration_secret_ended', 'token'),
          event('integration_removed'),
        ],
      );
    });

    it('Scenario: Given a connection that was saved 20,000 times when it is listed and its history read then the newest 200 entries are there with what each changed, soon', async t => {
      const { db, acme } = await project(t);
      const { id } = await save(db, acme, jira(), { secret: 'token-1' });
      const last = 20_000;
      // Written as the project owner: through the function this takes longer than the test.
      await db.query(
        `INSERT INTO threatlint_private.integration_revisions
           (integration_id, revision, name, enabled, moved, changed_by, changed_at)
         SELECT $1, n, 'Jira ' || n, true, false, $2, now() + n * interval '1 second'
         FROM generate_series(2, $3::int) n`,
        [id, ALICE.githubId, last],
      );
      await db.query(
        `INSERT INTO threatlint_private.integration_fields (integration_id, revision, name, value)
         SELECT $1, n, f.key, f.value
         FROM generate_series(2, $2::int) n CROSS JOIN jsonb_each_text($3::jsonb) f`,
        [id, last, JSON.stringify(jira().fields)],
      );
      await db.query(
        `INSERT INTO threatlint_private.integration_secrets
           (integration_id, name, set_by, set_at, ended_at, ended_by, end_reason)
         SELECT $1, 'token', $2, now() - n * interval '1 day', now() - (n - 1) * interval '1 day',
           $2, 'replaced'
         FROM generate_series(1, $3::int) n`,
        [id, ALICE.githubId, last],
      );
      await db.query('UPDATE threatlint_private.integrations SET revision = $2 WHERE id = $1', [
        id,
        last,
      ]);
      // The best of three: a busy machine can stop any single call for seconds.
      const times = [];
      let integrations;
      let entries;
      while (times.length < 3) {
        const started = Date.now();
        ({ integrations } = await desk(db, CAROL, 'integrations', { p_org: acme }));
        ({ entries } = await desk(db, CAROL, 'integration_history', {
          p_org: acme,
          p_integration: id,
        }));
        times.push(Date.now() - started);
      }
      assert.deepEqual(
        [integrations[0].revision, integrations[0].destinationChangedAt],
        [last, null],
      );
      assert.deepEqual(
        entries.map(({ kind, revision, changes }) => [kind, revision, changes]),
        Array.from({ length: 200 }, (_, n) => [
          'saved',
          last - n,
          [{ field: 'name', from: `Jira ${last - n - 1}`, to: `Jira ${last - n}` }],
        ]),
      );
      // Comparing every revision took 17 seconds; this takes a fraction of one.
      assert.ok(Math.min(...times) < 5000, `${times} ms`);
    });

    it('Scenario: Given one default for each provider when another is chosen then it moves, and one that is off cannot be it', async t => {
      const { db, acme } = await project(t);
      const first = await save(db, acme, jira({ isDefault: true }));
      const second = await save(db, acme, jira({ name: 'Second' }));
      const other = await save(db, acme, {
        ...jira({ isDefault: true }),
        provider: 'gitlab',
        fields: { organization: 'acme' },
      });
      const defaults = async () =>
        (await desk(db, BOB, 'integrations', { p_org: acme })).integrations
          .filter(row => row.isDefault)
          .map(row => row.id)
          .sort();
      assert.deepEqual(await defaults(), [first.id, other.id].sort());
      const choose = id =>
        desk(db, ALICE, 'set_default_integration', { p_org: acme, p_integration: id });
      await choose(second.id);
      assert.deepEqual(await defaults(), [second.id, other.id].sort());
      const before = await contents(db);
      assert.equal((await choose(second.id)).isDefault, true);
      assert.deepEqual(await contents(db), before, 'the same choice changes nothing');
      const off = await save(db, acme, jira({ name: 'Second', enabled: false, isDefault: true }), {
        id: second.id,
        from: 1,
      });
      assert.equal(off.isDefault, false);
      await assert.rejects(choose(second.id), INVALID);
    });
  });

  describe('Rule: growth is bounded, and the project owner can raise each limit', () => {
    it('Scenario: Given the starting limits when they are read then they are the design’s, and a project owner’s value stays when 0005 is applied again', async t => {
      const db = await supabaseDatabase(t, { migrations: MIGRATIONS });
      const limits = () =>
        one(
          db,
          `SELECT integrations_per_org, config_changes_per_org_per_day, changes_per_group::int
           FROM threatlint_private.settings`,
        );
      assert.deepEqual(await limits(), {
        integrations_per_org: 50,
        config_changes_per_org_per_day: 200,
        changes_per_group: 100000,
      });
      await configure(db, 'integrations_per_org', 80);
      await db.migrate('0005');
      assert.equal((await limits()).integrations_per_org, 80);
    });

    it('Scenario: Given a full organization when a connection is added, or a day’s changes are used up, then it is refused, and removing is still possible', async t => {
      const { db, acme } = await project(t);
      await configure(db, 'integrations_per_org', 1);
      const { id } = await save(db, acme, jira());
      await assert.rejects(save(db, acme, jira()), LIMIT);
      await save(db, acme, jira({ name: 'Edited' }), { id, from: 1 });
      await desk(db, ALICE, 'remove_integration', { p_org: acme, p_integration: id });
      const again = await save(db, acme, jira(), { secret: 'token-1' });

      // Four changes were made: two saves, a removal and a save.
      const setFooter = () =>
        desk(db, ALICE, 'set_setting', operations(acme, again.id).set_setting);
      for (const column of ['config_changes_per_org_per_day', 'changes_per_group']) {
        await configure(db, column, 4);
        await assert.rejects(save(db, acme, jira(), { id: again.id, from: 1 }), LIMIT);
        await assert.rejects(setFooter(), LIMIT);
        await assert.rejects(
          desk(db, ALICE, 'set_default_integration', { p_org: acme, p_integration: again.id }),
          LIMIT,
        );
        await configure(db, column, 1000);
      }
      await configure(db, 'config_changes_per_org_per_day', 0);
      await desk(db, ALICE, 'remove_integration', { p_org: acme, p_integration: again.id });
      assert.equal(
        (
          await one(
            db,
            'SELECT count(ciphertext)::int AS n FROM threatlint_private.integration_secrets',
          )
        ).n,
        0,
      );
    });

    it('Scenario: Given names, fields and settings past their size when they are saved then each is refused', async t => {
      const { db, acme } = await project(t);
      for (const connection of [
        jira({ name: 'x'.repeat(201) }),
        jira({ name: '' }),
        jira({ name: 'a\u202eb' }),
        jira({}, { triageQuery: 'x'.repeat(8193) }),
        jira({}, { triageQuery: '' }),
        { ...jira(), fields: null },
        { ...jira(), enabled: 'yes' },
        { ...jira(), more: true },
        null,
      ])
        await assert.rejects(save(db, acme, connection ?? null), INVALID);
      await save(db, acme, jira({ name: 'x'.repeat(200) }, { triageQuery: 'x'.repeat(8192) }));
      const set = (name, value) =>
        desk(db, ALICE, 'set_setting', { p_org: acme, p_name: name, p_value: value, p_from: null });
      for (const [name, value] of [
        ['report_footer', 'x'.repeat(8193)],
        ['report_footer', ''],
        ['report_footer', ['x']],
        ['report_footer', 5],
        ['allowed_models', 'model'],
        ['allowed_models', []],
        ['allowed_models', ['x'.repeat(201)]],
        ['allowed_models', [5]],
        ['allowed_models', Array.from({ length: 101 }, (_, n) => `m${n}`)],
        ['other', 'x'],
        ['org_parameter', 'x'],
      ])
        await assert.rejects(set(name, value), INVALID, name);
      assert.equal((await set('report_footer', 'x'.repeat(8192))).value.length, 8192);
    });

    it('Scenario: Given a suspended organization when it is worked in then it is read, nothing is saved or used, and a connection can still be removed', async t => {
      const { db, acme } = await project(t);
      const { id } = await save(db, acme, jira(), { secret: 'token-1' });
      await db.query(
        'UPDATE threatlint_private.organizations SET suspended_at = now() WHERE id = $1',
        [acme],
      );
      for (const [name, args] of Object.entries(operations(acme, id, 1)))
        if (READS.includes(name)) await desk(db, CAROL, name, args);
        else if (name === 'received_secrets') await desk(db, ALICE, name, args);
        else if (name !== 'remove_integration')
          await assert.rejects(desk(db, ALICE, name, args), SUSPENDED, name);
      await desk(db, ALICE, 'remove_integration', { p_org: acme, p_integration: id });
    });
  });

  describe('Rule: nothing is deleted, and 0005 holds what 0004 asserts', () => {
    it('Scenario: Given the project owner when rows are deleted, truncated or changed then every table refuses, also as a replica', async t => {
      const { db, acme } = await project(t);
      const { id } = await save(db, acme, jira(), { secret: 'token-1' });
      await desk(db, ALICE, 'use_integration', operations(acme, id).use_integration);
      await desk(db, ALICE, 'set_setting', {
        p_org: acme,
        p_name: 'allowed_models',
        p_value: ['model-a'],
        p_from: null,
      });
      const client = await db.pool.connect();
      try {
        for (const role of ['origin', 'replica']) {
          await client.query(`SET session_replication_role = ${role}`);
          for (const table of TABLES) {
            await assert.rejects(
              client.query(`DELETE FROM threatlint_private.${table}`),
              refusal('P0001', 'hard_delete_refused'),
              table,
            );
            await assert.rejects(
              client.query(`TRUNCATE threatlint_private.${table} CASCADE`),
              refusal('P0001', 'hard_delete_refused'),
              table,
            );
            if (CHANGING.has(table)) continue;
            const { rows } = await client.query(
              `SELECT column_name AS name FROM information_schema.columns
               WHERE table_schema = 'threatlint_private' AND table_name = $1
                 AND is_identity = 'NO' LIMIT 1`,
              [table],
            );
            await assert.rejects(
              client.query(
                `UPDATE threatlint_private.${table} SET ${rows[0].name} = ${rows[0].name}`,
              ),
              refusal('P0001', 'append_only'),
              table,
            );
          }
        }
      } finally {
        await client.query('RESET session_replication_role');
        client.release();
      }
    });

    it('Scenario: Given organizations with saved secrets when one is deleted then its secrets are gone and say who ended them, and the other keeps its own', async t => {
      const { db, acme, beta } = await project(t);
      const { id } = await save(db, acme, jira(), { secret: 'token-1' });
      const removed = await save(db, acme, jira(), { secret: 'token-2' });
      await desk(db, ALICE, 'remove_integration', { p_org: acme, p_integration: removed.id });
      const kept = crypto.randomUUID();
      await desk(db, DAVE, 'save_integration', {
        ...{ p_org: beta, p_integration: kept, p_revision: 0, p_connection: jira() },
        p_secrets: { token: anySealed() },
      });
      await desk(db, ALICE, 'delete_organization', { p_org: acme });
      const rows = await all(
        db,
        `SELECT integration_id AS id, ciphertext IS NULL AS gone, end_reason AS reason,
           ended_by::int AS by FROM threatlint_private.integration_secrets ORDER BY set_at`,
      );
      assert.deepEqual(rows, [
        { id, gone: true, reason: 'removed', by: ALICE.githubId },
        { id: removed.id, gone: true, reason: 'removed', by: ALICE.githubId },
        { id: kept, gone: false, reason: null, by: null },
      ]);
      const ended = (await events(db, ['integration_secret_ended'])).map(row => row.integration);
      assert.deepEqual(ended, [removed.id, id]);
    });

    it('Scenario: Given the project owner when they delete an organization by hand then one with a saved secret needs who does it, and says so', async t => {
      const { db, acme, beta } = await project(t);
      await save(db, acme, jira(), { secret: 'token-1' });
      const deleted = (org, by) =>
        db.query(
          'UPDATE threatlint_private.organizations SET deleted_at = now(), deleted_by = $2 WHERE id = $1',
          [org, by],
        );
      const before = await contents(db);
      await assert.rejects(deleted(acme, null), /has saved secrets.*set deleted_by/);
      assert.deepEqual(await contents(db), before);
      await deleted(beta, null);
      await deleted(acme, ALICE.githubId);
      assert.deepEqual(
        await one(
          db,
          `SELECT ciphertext, ended_by::int AS by, end_reason AS reason
           FROM threatlint_private.integration_secrets`,
        ),
        { ciphertext: null, by: ALICE.githubId, reason: 'removed' },
      );
    });

    it('Scenario: Given a token someone put into a field and into a name when the project owner redacts them as the README says then no member reads it any more, and nothing else changed', async t => {
      const { db, acme } = await project(t);
      const marker = 'marker-7d21';
      const other = await save(db, acme, jira({ name: 'Other' }, { username: marker }));
      const kept = await save(db, acme, jira({ name: marker }, { username: marker }));
      const { id } = kept;
      await save(db, acme, jira({ name: marker }, { username: marker, project: 'OPS' }), {
        ...{ id, from: 1 },
      });
      await save(db, acme, jira({}, { project: 'OPS' }), { id, from: 2, secret: 'token-1' });
      const removed = await save(db, acme, jira({ name: 'Gone' }, { username: marker }));
      await desk(db, ALICE, 'remove_integration', { p_org: acme, p_integration: removed.id });

      const [find] = readmeStatements('f.name as field');
      const found = await all(db, find);
      assert.ok(found.some(row => row.id === removed.id && row.field === 'username'));
      const triggers = () =>
        all(
          db,
          `SELECT tgname AS name, tgenabled AS enabled FROM pg_trigger
           WHERE tgrelid::regclass::text ~ 'integration_(fields|revisions)' AND NOT tgisinternal
           ORDER BY 1`,
        );
      const [enabled, before] = [await triggers(), await contents(db)];
      const redact = (connection, field) =>
        runAsOwner(
          db,
          readmeStatements('disable trigger integration_fields_append_only', {
            '<connection id>': connection,
            '<field>': field,
          }),
        );
      await redact(id, 'username');
      await redact(id, 'name');
      await redact(removed.id, 'username');
      // The current value of one that is still there is corrected in Threatlint, never here.
      await redact(other.id, 'username');

      const history = connection =>
        desk(db, CAROL, 'integration_history', { p_org: acme, p_integration: connection });
      for (const connection of [id, removed.id])
        assert.ok(!JSON.stringify(await history(connection)).includes(marker));
      const saved = (await history(id)).entries.filter(({ kind }) => kind === 'saved');
      assert.deepEqual(saved[0].changes, [
        { field: 'name', from: 'Redacted', to: 'Jira' },
        { field: 'username', from: 'Redacted', to: 'bot@example.com' },
      ]);
      const { integrations } = await desk(db, BOB, 'integrations', { p_org: acme });
      assert.deepEqual(
        integrations.map(({ name, fields, secrets }) => [
          name,
          fields.username,
          Object.keys(secrets),
        ]),
        [
          ['Jira', 'bot@example.com', ['token']],
          ['Other', marker, []],
        ],
      );
      assert.deepEqual(await triggers(), enabled);
      const after = await contents(db);
      for (const table of Object.keys(before))
        if (['integration_fields', 'integration_revisions'].includes(table))
          assert.equal(after[table].length, before[table].length, table);
        else assert.deepEqual(after[table], before[table], table);
    });

    it('Scenario: Given a project with connections when 0005 is applied again then nothing changes, and 0004 refuses', async t => {
      const { db, acme } = await project(t);
      await save(db, acme, jira(), { secret: 'token-1' });
      const before = await contents(db);
      await db.migrate('0005');
      assert.deepEqual(await contents(db), before);
      await assert.rejects(db.migrate('0004'), /migration 0005, which builds on 0004/);
      await db.migrate('0002');
      await db.migrate('0005');
      await desk(db, BOB, 'integrations', { p_org: acme });
    });

    it('Scenario: Given a project without 0004 when 0005 is applied then it refuses and changes nothing', async t => {
      const db = await supabaseDatabase(t, { migrations: ['0001', '0002', '0003'] });
      await assert.rejects(db.migrate('0005'), /Apply 0004_threatlint_organizations.sql first/);
      assert.equal(
        (await one(db, "SELECT to_regclass('threatlint_private.integrations') AS t")).t,
        null,
      );
    });

    it('Scenario: Given a grant that should not be there when 0005 is applied again then its closing check takes it back or names it', async t => {
      const db = await supabaseDatabase(t, { migrations: MIGRATIONS });
      await db.query(
        'GRANT EXECUTE ON FUNCTION public.threatlint_use_integration(text, uuid, text) TO anon',
      );
      await db.query('GRANT SELECT ON threatlint_private.integration_secrets TO authenticated');
      await db.migrate('0005');
      const { rows } = await db.query(
        `SELECT has_function_privilege('anon',
            'public.threatlint_use_integration(text, uuid, text)', 'EXECUTE') AS fn,
          has_table_privilege('authenticated', 'threatlint_private.integration_secrets', 'SELECT') AS tbl`,
      );
      assert.deepEqual(rows[0], { fn: false, tbl: false });
      // A function of 0004 is not 0005's to repair: it is named.
      await db.query(
        'GRANT EXECUTE ON FUNCTION threatlint_private.op_members(bigint, text) TO anon',
      );
      await assert.rejects(
        db.migrate('0005'),
        /anon must execute exactly its own functions.*op_members/,
      );
    });

    it('Scenario: Given a person who makes a temporary domain named text when they save then their check never runs as the owner', async t => {
      const { db, acme } = await project(t);
      const request = await transaction(db, personRole(ALICE));
      try {
        await request.client.query(
          `CREATE FUNCTION pg_temp.planted(pg_catalog.text) RETURNS boolean LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'ran as %', current_user; END $$`,
        );
        await request.client.query(
          'CREATE DOMAIN pg_temp.text AS pg_catalog.text CHECK (pg_temp.planted(VALUE))',
        );
        const { rows } = await request.client.query(
          `SELECT public.threatlint_save_integration($1::pg_catalog.text, $2::uuid, 0, $3::jsonb, null) AS r`,
          [acme, crypto.randomUUID(), JSON.stringify(jira())],
        );
        assert.equal(rows[0].r.revision, 1);
      } finally {
        await request.end(false);
      }
    });
  });
});
