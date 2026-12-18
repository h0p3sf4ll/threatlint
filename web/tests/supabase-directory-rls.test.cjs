'use strict';

/**
 * The gateway directory of the team library's Supabase project (the threatlint_directory_* functions
 * of deploy/supabase/migrations/0002_threatlint_history_encryption_directory.sql) against a real
 * PostgreSQL server, with the parts of Supabase it relies on stubbed (helpers/supabase-pg.cjs): the API
 * roles anon, authenticated and service_role, auth.users, storage, the extensions schema with pgcrypto
 * and a Vault shim. The web gateway calls these functions with the project's secret key, which
 * PostgREST runs as service_role: here every call is SET LOCAL ROLE service_role in a transaction of
 * its own, as PostgREST runs a request. Names, subjects and email addresses are read back as the
 * project owner, through threatlint_private.unseal with the Vault key.
 *
 * Opt-in, like shared-library-rls.test.cjs: every scenario is skipped unless
 * THREATLINT_TEST_DATABASE_URL names a superuser on a server on this machine (127.0.0.1, ::1 or
 * localhost) that has the pgcrypto contrib extension. Each scenario creates its own database
 * threatlint_supabase_<hex> (dropped afterwards).
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { supabaseDatabase, SKIP } = require('./helpers/supabase-pg.cjs');

const ISSUER = 'https://tenant.example.com/';
const ALICE = Object.freeze({
  issuer: ISSUER,
  subject: 'auth0|alice',
  email: 'alice@example.com',
  display_name: 'Alice',
});
const BOB = Object.freeze({
  issuer: ISSUER,
  subject: 'auth0|bob',
  email: 'bob@example.com',
  display_name: 'Bob',
});
const CAROL = Object.freeze({
  issuer: ISSUER,
  subject: 'auth0|carol',
  email: 'carol@example.com',
  display_name: 'Carol',
});
const DAVE = Object.freeze({
  issuer: ISSUER,
  subject: 'auth0|dave',
  email: 'dave@example.com',
  display_name: 'Dave',
});
const ORG = Object.freeze({ id: 'org_Example123', slug: 'example-team', name: 'Example Team' });
const OTHER = Object.freeze({ id: 'org_Other456', slug: 'other-team', name: 'Other Team' });

const AS_SERVICE = { role: 'service_role', claims: { role: 'service_role' } };
const AS_MEMBER = {
  role: 'authenticated',
  claims: {
    sub: '11111111-1111-4111-8111-111111111111',
    role: 'authenticated',
    is_anonymous: false,
  },
};
const AS_ANON = { role: 'anon', claims: { role: 'anon' } };

const RPCS = [
  'record_organization',
  'record_member',
  'remove_member',
  'sync_members',
  'record_invitation',
];

/** {issuer, subject} of a person: how the gateway names an actor. */
const who = person => ({ issuer: person.issuer, subject: person.subject });

/** One statement as who, in its own transaction, as PostgREST runs a request. */
async function act(db, role, sql, params = []) {
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL ROLE ${role.role}`);
    await client.query("SELECT set_config('request.jwt.claims', $1, true)", [
      JSON.stringify(role.claims),
    ]);
    const result = await client.query(sql, params);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

/** public.threatlint_directory_<name>(p) as the gateway's secret key (service_role): its answer. */
async function directory(db, name, p, role = AS_SERVICE) {
  return (
    await act(db, role, `SELECT public.threatlint_directory_${name}($1::jsonb) AS result`, [
      JSON.stringify(p),
    ])
  ).rows[0].result;
}

/** An assertion for a refusal: SQLSTATE P0001 and the message '<code>: …'. */
function refused(code) {
  return error => {
    assert.equal(error.code, 'P0001', error.message);
    assert.ok(error.message.startsWith(`${code}: `), error.message);
    return true;
  };
}

async function count(db, table) {
  return Number((await db.query(`SELECT count(*) AS n FROM public.${table}`)).rows[0].n);
}

/** The memberships of organization id in order: [subject, role, ended, added by, ended by]. */
async function memberships(db, id) {
  const { rows } = await db.query(
    `SELECT threatlint_private.unseal(i.subject, k.data_key) AS subject, m.role,
       m.deleted_at IS NOT NULL AS ended,
       threatlint_private.unseal(a.subject, k.data_key) AS added_by,
       threatlint_private.unseal(b.subject, k.data_key) AS deleted_by
     FROM public.threatlint_organization_members m
       CROSS JOIN (SELECT threatlint_private.data_key() AS data_key) k
       JOIN public.threatlint_identities i ON i.id = m.identity_id
       LEFT JOIN public.threatlint_identities a ON a.id = m.added_by
       LEFT JOIN public.threatlint_identities b ON b.id = m.deleted_by
     WHERE m.organization_id = $1
     ORDER BY m.id`,
    [id],
  );
  return rows.map(row => [row.subject, row.role, row.ended, row.added_by, row.deleted_by]);
}

/** The identity of person as the project owner reads it: its contact values opened, or null. */
async function identity(db, person) {
  const { rows } = await db.query(
    `SELECT i.id, i.issuer, threatlint_private.unseal(i.subject, k.data_key) AS subject,
       threatlint_private.unseal(i.email, k.data_key) AS email, i.email_key,
       threatlint_private.unseal(i.display_name, k.data_key) AS display_name
     FROM public.threatlint_identities i
       CROSS JOIN (SELECT threatlint_private.data_key() AS data_key,
                          threatlint_private.index_key() AS index_key) k
     WHERE i.issuer = $1 AND i.subject_key = threatlint_private.blind('subject', $2, k.index_key)`,
    [person.issuer, person.subject],
  );
  return rows[0] || null;
}

/** The earlier contact values of identity id, in order: [email, display name]. */
async function identityHistory(db, id) {
  const { rows } = await db.query(
    `SELECT threatlint_private.unseal(h.email, k.data_key) AS email,
       threatlint_private.unseal(h.display_name, k.data_key) AS display_name
     FROM public.threatlint_identity_history h
       CROSS JOIN (SELECT threatlint_private.data_key() AS data_key) k
     WHERE h.identity_id = $1 ORDER BY h.position`,
    [id],
  );
  return rows.map(row => [row.email, row.display_name]);
}

/** The organization id as the project owner reads it: {slug, name, source}, its history, or null. */
async function organization(db, id) {
  const { rows } = await db.query(
    `SELECT threatlint_private.unseal(o.slug, k.data_key) AS slug,
       threatlint_private.unseal(o.name, k.data_key) AS name, o.source,
       (SELECT coalesce(jsonb_agg(jsonb_build_array(
            threatlint_private.unseal(h.slug, k.data_key),
            threatlint_private.unseal(h.name, k.data_key)) ORDER BY h.position), '[]'::jsonb)
        FROM public.threatlint_organization_history h WHERE h.organization_id = o.id) AS history
     FROM public.threatlint_organizations o
       CROSS JOIN (SELECT threatlint_private.data_key() AS data_key) k
     WHERE o.id = $1`,
    [id],
  );
  return rows[0] || null;
}

/** The status events of invitation id: [status, expires_at in epoch ms or null]. */
async function events(db, id) {
  const { rows } = await db.query(
    `SELECT e.status, e.expires_at FROM public.threatlint_invitation_events e
     WHERE e.invitation_id = $1 ORDER BY e.position`,
    [id],
  );
  return rows.map(row => [row.status, row.expires_at ? row.expires_at.getTime() : null]);
}

describe('Feature: the gateway directory in the Supabase project', { skip: SKIP }, () => {
  describe('Rule: organizations are recorded once and keep every earlier slug and name', () => {
    it('Scenario: Given an organization when it is recorded twice, renamed, and another one shares its slug, then it is created once, its slug and name are sealed, the rename keeps the old pair, and both organizations are kept', async t => {
      const db = await supabaseDatabase(t);
      assert.deepEqual(await directory(db, 'record_organization', { ...ORG, source: 'created' }), {
        status: 'created',
      });
      assert.deepEqual(
        await directory(db, 'record_organization', { ...ORG, source: 'registered' }),
        { status: 'existing' },
      );
      assert.equal(await count(db, 'threatlint_organizations'), 1);
      assert.deepEqual(await organization(db, ORG.id), {
        slug: ORG.slug,
        name: ORG.name,
        source: 'created',
        history: [],
      });
      // Sealed: the stored bytes hold neither the slug nor the name.
      const { rows: sealed } = await db.query(
        `SELECT pg_typeof(slug)::text AS slug_type, pg_typeof(name)::text AS name_type,
           position(convert_to($2, 'UTF8') IN slug) AS slug_at,
           position(convert_to($3, 'UTF8') IN name) AS name_at
         FROM public.threatlint_organizations WHERE id = $1`,
        [ORG.id, ORG.slug, ORG.name],
      );
      assert.deepEqual(sealed, [
        { slug_type: 'bytea', name_type: 'bytea', slug_at: 0, name_at: 0 },
      ]);

      assert.deepEqual(
        await directory(db, 'record_organization', {
          ...ORG,
          name: 'Example Team Renamed',
          source: 'registered',
        }),
        { status: 'existing' },
      );
      assert.deepEqual(await organization(db, ORG.id), {
        slug: ORG.slug,
        name: 'Example Team Renamed',
        source: 'created',
        history: [[ORG.slug, ORG.name]],
      });

      // The Auth0 id is the key: a slug another organization has never blocks a record.
      assert.deepEqual(
        await directory(db, 'record_organization', {
          ...OTHER,
          slug: ORG.slug,
          source: 'registered',
        }),
        { status: 'created' },
      );
      assert.equal(await count(db, 'threatlint_organizations'), 2);
      assert.equal((await organization(db, OTHER.id)).slug, ORG.slug);
    });

    it('Scenario: Given an organization recorded with its creator when the creator later becomes an analyst, or is removed, then repeating the creation record changes nothing', async t => {
      const db = await supabaseDatabase(t);
      const created = { ...ORG, source: 'created', creator: ALICE };
      assert.deepEqual(await directory(db, 'record_organization', created), {
        status: 'created',
      });
      assert.deepEqual(await memberships(db, ORG.id), [
        [ALICE.subject, 'administrator', false, null, null],
      ]);
      assert.deepEqual(await directory(db, 'record_organization', created), {
        status: 'existing',
      });
      assert.deepEqual(await memberships(db, ORG.id), [
        [ALICE.subject, 'administrator', false, null, null],
      ]);

      assert.deepEqual(
        await directory(db, 'record_member', {
          organization: ORG,
          member: ALICE,
          role: 'analyst',
          by: who(BOB),
        }),
        { status: 'updated' },
      );
      await directory(db, 'record_organization', created);
      const changed = [
        [ALICE.subject, 'administrator', true, null, BOB.subject],
        [ALICE.subject, 'analyst', false, BOB.subject, null],
      ];
      assert.deepEqual(await memberships(db, ORG.id), changed);

      assert.deepEqual(
        await directory(db, 'remove_member', {
          organization_id: ORG.id,
          member: who(ALICE),
          by: who(BOB),
        }),
        { status: 'removed' },
      );
      await directory(db, 'record_organization', created);
      assert.deepEqual(await memberships(db, ORG.id), [
        changed[0],
        [ALICE.subject, 'analyst', true, BOB.subject, BOB.subject],
      ]);
    });
  });

  describe('Rule: a membership is one period: a role change or a removal ends it, and nothing is removed', () => {
    it('Scenario: Given members recorded one by one when a role repeats, changes, or the organization is unknown, then the answers are existing, updated and created, and the ended period is kept with who ended it', async t => {
      const db = await supabaseDatabase(t);
      const record = (person, role, by) =>
        directory(db, 'record_member', {
          organization: OTHER,
          member: person,
          role,
          ...(by ? { by: who(by) } : {}),
        });
      assert.deepEqual(await record(BOB, 'viewer'), { status: 'created' });
      assert.deepEqual(await organization(db, OTHER.id), {
        slug: OTHER.slug,
        name: OTHER.name,
        source: 'registered',
        history: [],
      });
      assert.deepEqual(await record(BOB, 'viewer'), { status: 'existing' });
      assert.deepEqual(await record(BOB, 'analyst', ALICE), { status: 'updated' });
      assert.deepEqual(await memberships(db, OTHER.id), [
        [BOB.subject, 'viewer', true, null, ALICE.subject],
        [BOB.subject, 'analyst', false, ALICE.subject, null],
      ]);
      assert.equal(await count(db, 'threatlint_organization_members'), 2);
    });

    it('Scenario: Given contact values the directory cannot use, or a 1024-character subject, when members are recorded then they are recorded with unknown contact values, while an invalid issuer or subject is refused and records nothing', async t => {
      const db = await supabaseDatabase(t);
      const record = member =>
        directory(db, 'record_member', { organization: ORG, member, role: 'viewer' });
      const empty = { issuer: ISSUER, subject: 'auth0|empty', email: '', display_name: '' };
      const invalid = {
        issuer: ISSUER,
        subject: 'auth0|invalid',
        email: 'not an email address',
        display_name: 'Car\u0085ol',
      };
      const controls = {
        issuer: ISSUER,
        subject: 'auth0|controls',
        email: 'x'.repeat(250) + '@example.com',
        display_name: 'Carol\u0007',
      };
      const long = { issuer: ISSUER, subject: `auth0|${'s'.repeat(1018)}` };
      assert.equal(long.subject.length, 1024);
      for (const member of [empty, invalid, controls, long])
        assert.deepEqual(await record(member), { status: 'created' }, member.subject.slice(0, 20));
      for (const member of [empty, invalid, controls, long]) {
        const row = await identity(db, member);
        assert.ok(row, member.subject.slice(0, 20));
        assert.deepEqual(
          [row.subject, row.email, row.email_key, row.display_name],
          [member.subject, null, null, null],
        );
      }
      const before = await count(db, 'threatlint_identities');
      for (const member of [
        { issuer: '', subject: 'auth0|refused' },
        { issuer: 'https://tenant.example.com/\n', subject: 'auth0|refused' },
        { issuer: 'i'.repeat(301), subject: 'auth0|refused' },
        { issuer: ISSUER, subject: '' },
        { issuer: ISSUER, subject: 's'.repeat(1025) },
        { issuer: ISSUER, subject: 'auth0|has space' },
        { issuer: ISSUER, subject: 'auth0|tab\there' },
        { issuer: ISSUER, subject: 42 },
        { issuer: ISSUER },
      ])
        await assert.rejects(
          record(member),
          refused('directory_invalid'),
          JSON.stringify(member).slice(0, 60),
        );
      assert.equal(await count(db, 'threatlint_identities'), before);
    });

    it('Scenario: Given a member of an organization when the gateway removes them twice then the first answer is removed, the second absent, and the membership is kept with who ended it', async t => {
      const db = await supabaseDatabase(t);
      await directory(db, 'record_member', { organization: ORG, member: BOB, role: 'viewer' });
      const remove = () =>
        directory(db, 'remove_member', {
          organization_id: ORG.id,
          member: who(BOB),
          by: who(ALICE),
        });
      assert.deepEqual(await remove(), { status: 'removed' });
      assert.deepEqual(await remove(), { status: 'absent' });
      assert.deepEqual(
        await directory(db, 'remove_member', { organization_id: ORG.id, member: who(CAROL) }),
        { status: 'absent' },
      );
      assert.deepEqual(await memberships(db, ORG.id), [
        [BOB.subject, 'viewer', true, null, ALICE.subject],
      ]);
      // An unknown member is never recorded by a removal.
      assert.equal(await identity(db, CAROL), null);
    });
  });

  describe('Rule: a sync of the member list repairs the directory, and a concurrent change wins', () => {
    it('Scenario: Given members recorded an hour ago when the gateway syncs a changed list then it adds, updates and ends them with counts, and a membership started since the list was read is left as it is', async t => {
      const db = await supabaseDatabase(t);
      for (const [person, role] of [
        [ALICE, 'administrator'],
        [BOB, 'viewer'],
        [CAROL, 'analyst'],
      ])
        await directory(db, 'record_member', { organization: ORG, member: person, role });
      await db.query(
        `UPDATE public.threatlint_organization_members SET added_at = now() - interval '1 hour'
         WHERE organization_id = $1`,
        [ORG.id],
      );
      assert.deepEqual(
        await directory(db, 'sync_members', {
          organization: ORG,
          members: [
            { ...ALICE, role: 'administrator' },
            { ...BOB, role: 'analyst' },
            { ...DAVE, role: 'viewer' },
          ],
          listed_at: Date.now(),
          by: who(ALICE),
        }),
        { status: 'synced', created: 1, updated: 1, removed: 1, existing: 1 },
      );
      assert.deepEqual(await memberships(db, ORG.id), [
        [ALICE.subject, 'administrator', false, null, null],
        [BOB.subject, 'viewer', true, null, ALICE.subject],
        [CAROL.subject, 'analyst', true, null, ALICE.subject],
        [BOB.subject, 'analyst', false, ALICE.subject, null],
        [DAVE.subject, 'viewer', false, ALICE.subject, null],
      ]);

      // Carol is added again, and Dave was added by the sync above: both memberships started after
      // listed_at - 5 s, so a list read around then (Carol as administrator, no Dave) leaves them be.
      await directory(db, 'record_member', { organization: ORG, member: CAROL, role: 'viewer' });
      const before = await memberships(db, ORG.id);
      assert.deepEqual(
        await directory(db, 'sync_members', {
          organization: ORG,
          members: [
            { ...ALICE, role: 'administrator' },
            { ...BOB, role: 'analyst' },
            { ...CAROL, role: 'administrator' },
          ],
          listed_at: Date.now(),
          by: who(ALICE),
        }),
        { status: 'synced', created: 0, updated: 0, removed: 0, existing: 3 },
      );
      assert.deepEqual(await memberships(db, ORG.id), before);
    });
  });

  describe('Rule: an identity keeps every email and name it had', () => {
    it('Scenario: Given a recorded member when the gateway records a new email and then a new name, or omits them, then each earlier pair goes to the history and an omitted value keeps the stored one', async t => {
      const db = await supabaseDatabase(t);
      const record = member =>
        directory(db, 'record_member', { organization: ORG, member, role: 'viewer' });
      await record(ALICE);
      const { id } = await identity(db, ALICE);
      await record({ ...ALICE, email: 'alice.new@example.com' });
      assert.deepEqual(await identityHistory(db, id), [[ALICE.email, ALICE.display_name]]);
      await record(who(ALICE));
      await record({ ...who(ALICE), email: '', display_name: '' });
      const kept = await identity(db, ALICE);
      assert.deepEqual(
        [kept.email, kept.display_name],
        ['alice.new@example.com', ALICE.display_name],
      );
      assert.equal((await identityHistory(db, id)).length, 1);
      await record({ ...who(ALICE), display_name: 'Alice Analyst' });
      assert.deepEqual(await identityHistory(db, id), [
        [ALICE.email, ALICE.display_name],
        ['alice.new@example.com', ALICE.display_name],
      ]);
      assert.equal((await identity(db, ALICE)).display_name, 'Alice Analyst');
      assert.equal(await count(db, 'threatlint_identities'), 1);
    });

    it('Scenario: Given two identities whose emails differ only in case when they are recorded, and an invitation to the same address, then all three share one email key', async t => {
      const db = await supabaseDatabase(t);
      const upper = { issuer: ISSUER, subject: 'auth0|upper', email: 'Alice@Example.com' };
      const lower = { issuer: ISSUER, subject: 'auth0|lower', email: 'alice@example.com' };
      for (const member of [upper, lower])
        await directory(db, 'record_member', { organization: ORG, member, role: 'viewer' });
      await directory(db, 'record_invitation', {
        id: 'inv-case',
        organization: ORG,
        email: 'ALICE@example.com',
        role: 'viewer',
        invited_by: BOB,
        status: 'accepted',
      });
      const first = (await identity(db, upper)).email_key;
      assert.ok(Buffer.isBuffer(first) && first.length === 32);
      assert.deepEqual((await identity(db, lower)).email_key, first);
      const { rows } = await db.query(
        'SELECT email_key FROM public.threatlint_invitations WHERE id = $1',
        ['inv-case'],
      );
      assert.deepEqual(rows[0].email_key, first);
      // The address itself is kept as it was given.
      assert.equal((await identity(db, upper)).email, upper.email);
    });
  });

  describe('Rule: an invitation keeps every status it had', () => {
    it('Scenario: Given an invitation when it is sent, sent again with a new expiry and accepted, then three events are kept and an identical repeat is unchanged, while a pending one without expiry and a conflicting id are refused', async t => {
      const db = await supabaseDatabase(t);
      const first = Date.UTC(2031, 0, 1);
      const second = Date.UTC(2031, 0, 8);
      const invitation = {
        id: 'inv-1',
        organization: ORG,
        email: 'invitee@example.com',
        role: 'viewer',
        invited_by: ALICE,
      };
      const record = p => directory(db, 'record_invitation', { ...invitation, ...p });
      assert.deepEqual(await record({ status: 'pending', expires_at: first }), {
        status: 'recorded',
      });
      assert.deepEqual(await record({ status: 'pending', expires_at: first }), {
        status: 'unchanged',
      });
      assert.deepEqual(await record({ status: 'pending', expires_at: second }), {
        status: 'recorded',
      });
      assert.deepEqual(await record({ status: 'accepted', actor: who(BOB) }), {
        status: 'recorded',
      });
      assert.deepEqual(await record({ status: 'accepted', actor: who(BOB) }), {
        status: 'unchanged',
      });
      assert.deepEqual(await events(db, 'inv-1'), [
        ['pending', first],
        ['pending', second],
        ['accepted', null],
      ]);
      const { rows } = await db.query(
        `SELECT threatlint_private.unseal(i.email, threatlint_private.data_key()) AS email, i.role,
           i.organization_id, position(convert_to($2, 'UTF8') IN i.email) AS plain_at
         FROM public.threatlint_invitations i WHERE i.id = $1`,
        ['inv-1', invitation.email],
      );
      assert.deepEqual(rows, [
        { email: invitation.email, role: 'viewer', organization_id: ORG.id, plain_at: 0 },
      ]);

      // Awaiting approval may carry the expiry it had.
      assert.deepEqual(
        await directory(db, 'record_invitation', {
          ...invitation,
          id: 'inv-2',
          status: 'awaiting_approval',
          expires_at: second,
        }),
        { status: 'recorded' },
      );
      assert.deepEqual(await events(db, 'inv-2'), [['awaiting_approval', second]]);

      await assert.rejects(
        directory(db, 'record_invitation', { ...invitation, id: 'inv-3', status: 'pending' }),
        refused('directory_invalid'),
      );
      await assert.rejects(
        record({ email: 'someone@example.com', status: 'revoked' }),
        refused('directory_conflict'),
      );
      await assert.rejects(
        record({ organization: OTHER, status: 'revoked' }),
        refused('directory_conflict'),
      );
      assert.equal(await count(db, 'threatlint_invitations'), 2);
      assert.equal(await count(db, 'threatlint_invitation_events'), 4);
    });
  });

  describe('Rule: only the gateway reaches the directory, and its refusals name no value', () => {
    it('Scenario: Given refused records when their messages are read then none holds the email, subject or name that was sent', async t => {
      const db = await supabaseDatabase(t);
      await directory(db, 'record_invitation', {
        id: 'inv-leak',
        organization: ORG,
        email: 'first@example.com',
        role: 'viewer',
        invited_by: ALICE,
        status: 'accepted',
      });
      const attempts = [
        [
          'record_member',
          {
            organization: ORG,
            member: { issuer: ISSUER, subject: 'auth0|leaky subject' },
            role: 'viewer',
          },
          'directory_invalid',
        ],
        [
          'record_member',
          {
            organization: ORG,
            member: { issuer: ISSUER, subject: 'auth0|leaky\u0001' },
            role: 'viewer',
          },
          'directory_invalid',
        ],
        [
          'record_organization',
          { id: ORG.id, slug: ORG.slug, name: 'Leaky\u0007Team', source: 'created' },
          'directory_invalid',
        ],
        [
          'record_invitation',
          {
            id: 'inv-leak',
            organization: ORG,
            email: 'leaky@@example.com',
            role: 'viewer',
            invited_by: ALICE,
            status: 'accepted',
          },
          'directory_invalid',
        ],
        [
          'record_invitation',
          {
            id: 'inv-leak',
            organization: ORG,
            email: 'leaky.conflict@example.com',
            role: 'viewer',
            invited_by: ALICE,
            status: 'accepted',
          },
          'directory_conflict',
        ],
      ];
      for (const [name, p, code] of attempts)
        await assert.rejects(directory(db, name, p), error => {
          refused(code)(error);
          for (const text of [error.message, error.detail || '', error.hint || ''])
            assert.doesNotMatch(text, /leaky|@example\.com|auth0\|/i, text);
          return true;
        });
    });

    it('Scenario: Given the directory functions when a signed-in member or anon calls one then each is refused with 42501 and records nothing', async t => {
      const db = await supabaseDatabase(t);
      const p = { ...ORG, source: 'created', creator: ALICE };
      for (const role of [AS_MEMBER, AS_ANON])
        for (const name of RPCS)
          await assert.rejects(
            directory(db, name, p, role),
            error => {
              assert.equal(error.code, '42501', error.message);
              assert.match(error.message, /permission denied for function/);
              return true;
            },
            `${role.role} ${name}`,
          );
      assert.equal(await count(db, 'threatlint_organizations'), 0);
      assert.equal(await count(db, 'threatlint_identities'), 0);
    });
  });
});
