'use strict';

/**
 * The organization records (lib/organization-records): the settings, the column encryption, which
 * store a gateway gets, the Supabase store's requests and error answers through a fake transport,
 * and the move of an earlier gateway's document into Supabase. The invitation rules themselves run
 * against every store in invitation-service.test.cjs. Nothing leaves the machine.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { organizationRecordsConfig } = require('../lib/organization-records/config.cjs');
const { createRecordCodec, binding } = require('../lib/organization-records/codec.cjs');
const { createSupabaseOrganizationRecords } = require('../lib/organization-records/supabase.cjs');
const {
  createOrganizationRecords,
  NOT_CONFIGURED,
} = require('../lib/organization-records/index.cjs');
const { recorder } = require('./helpers/fetch-recorder.cjs');
const { TEST_KEY, PREVIOUS_KEY, SECRET_KEY } = require('./helpers/organization-records.cjs');

const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';
const ISSUER = 'https://tenant.auth0.test/';
const ACME = { slug: 'acme', name: 'Acme Security', organizationId: 'org_Acme123' };
const KEY = TEST_KEY.toString('base64');
const PREVIOUS = PREVIOUS_KEY.toString('base64url');
const ENV = Object.freeze({
  THREATLINT_SUPABASE_URL: PROJECT,
  THREATLINT_SUPABASE_SECRET_KEY: SECRET_KEY,
  THREATLINT_SUPABASE_ENCRYPTION_KEY: KEY,
});
const jwt = claims =>
  [{ alg: 'HS256', typ: 'JWT' }, claims, 'signature']
    .map(part =>
      typeof part === 'string' ? part : Buffer.from(JSON.stringify(part)).toString('base64url'),
    )
    .join('.');

function directory(t) {
  const value = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-organization-records-'));
  t.after(() => fs.rmSync(value, { recursive: true, force: true }));
  return value;
}

/** A PostgREST answer: an RPC's JSON, or { status, code, message } for an error. */
const answer = (status, body) => Response.json(body, { status });

/** The invitation row the RPC answers for a create_invitation request p. */
function createdRow(p) {
  return {
    id: p.id,
    organizationId: p.organization.organizationId,
    emailCiphertext: p.emailCiphertext,
    role: p.role,
    invitedBySubject: p.invitedBySubject,
    invitedByNameCiphertext: p.invitedByNameCiphertext,
    status: 'pending',
    acceptedBySubject: null,
    createdAt: p.at,
    statusAt: p.at,
    tokenId: p.token.id,
    tokenStatus: 'active',
    expiresAt: p.token.expiresAt,
    claim: null,
  };
}

const NEW_INVITATION = Object.freeze({
  organization: ACME,
  invitation: {
    id: '0a6e2c55-7f2f-4a8e-9d55-2d4f2b9e7a10',
    email: 'bob@acme.test',
    role: 'viewer',
    invitedBy: { subject: 'github|admin', displayName: 'Alice Admin' },
  },
  token: {
    id: '5b0b7c1e-3b9e-4a52-8f8c-0d1f7a8a9b20',
    hash: 'a'.repeat(64),
    createdAt: 1000,
    expiresAt: 2000,
  },
  limits: { maxOpen: 200, maxEmailsPerDay: 20 },
  at: 1000,
});

describe('Feature: the gateway settings for its organization records', () => {
  it('Scenario: Given each combination of settings, then the records are off, disabled or configured, and a bad key stops startup without naming its value', () => {
    for (const [env, expected] of [
      [{}, null],
      [{ THREATLINT_SUPABASE_ENCRYPTION_KEY: KEY }, null],
      [
        { ...ENV, THREATLINT_SUPABASE_ENCRYPTION_KEY: '' },
        { disabled: 'THREATLINT_SUPABASE_ENCRYPTION_KEY is not set' },
      ],
      [
        { ...ENV, THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS: ` ${PREVIOUS} ,` },
        { url: PROJECT, key: SECRET_KEY, encryptionKey: TEST_KEY, previousKeys: [PREVIOUS_KEY] },
      ],
    ])
      assert.deepEqual(organizationRecordsConfig(env), expected, JSON.stringify(env));
    for (const [env, setting] of [
      [
        { ...ENV, THREATLINT_SUPABASE_ENCRYPTION_KEY: 'c2hvcnQ=' },
        'THREATLINT_SUPABASE_ENCRYPTION_KEY',
      ],
      [
        { ...ENV, THREATLINT_SUPABASE_ENCRYPTION_KEY: `${KEY.slice(0, -2)}!!` },
        'THREATLINT_SUPABASE_ENCRYPTION_KEY',
      ],
      [
        { ...ENV, THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS: `${PREVIOUS},not-a-key` },
        'THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS',
      ],
      [
        { THREATLINT_SUPABASE_PREVIOUS_ENCRYPTION_KEYS: PREVIOUS },
        'THREATLINT_SUPABASE_ENCRYPTION_KEY',
      ],
    ])
      assert.throws(
        () => organizationRecordsConfig(env),
        error =>
          error.message.includes(setting) &&
          !Object.values(env).some(value => value.length > 8 && error.message.includes(value)),
      );
  });
});

describe('Feature: people are encrypted before they are stored', () => {
  const codec = createRecordCodec({ key: TEST_KEY });
  const where = binding('invitations', 'email_ciphertext', NEW_INVITATION.invitation.id);

  it('Scenario: Given a sealed value, then it opens only in its own row and column and with an untouched ciphertext, and a failure names neither the value nor the key', () => {
    const sealed = codec.seal('bob@acme.test', where);
    assert.match(sealed, /^v1:[0-9a-f]{8}:[A-Za-z0-9+/]+={0,2}$/);
    assert.notEqual(codec.seal('bob@acme.test', where), sealed, 'a new IV each time');
    assert.equal(codec.open(sealed, where), 'bob@acme.test');
    const bytes = Buffer.from(sealed.split(':')[2], 'base64');
    bytes[bytes.length - 1] ^= 1;
    for (const [value, at] of [
      [sealed, binding('invitations', 'email_ciphertext', crypto.randomUUID())],
      [sealed, binding('invitations', 'invited_by_name_ciphertext', NEW_INVITATION.invitation.id)],
      [`${sealed.split(':').slice(0, 2).join(':')}:${bytes.toString('base64')}`, where],
      [sealed.replace(/^v1:[0-9a-f]{8}/, 'v1:00000000'), where],
      ['bob@acme.test', where],
    ])
      assert.throws(
        () => codec.open(value, at),
        error =>
          error.message === 'An encrypted organization record could not be read' &&
          !error.message.includes(KEY),
      );
  });

  it('Scenario: Given a rotated key, then values sealed with the previous key still open, and the email index is the same for any case or spacing, with the old index kept for lookups', () => {
    const before = createRecordCodec({ key: PREVIOUS_KEY });
    const after = createRecordCodec({ key: TEST_KEY, previousKeys: [PREVIOUS_KEY] });
    const sealed = before.seal('Alice Admin', where);
    assert.equal(after.open(sealed, where), 'Alice Admin');
    assert.equal(after.sealedWith(sealed), false);
    assert.equal(after.sealedWith(after.seal('Alice Admin', where)), true);
    assert.equal(after.emailIndex(' Bob@ACME.test '), after.emailIndex('bob@acme.test'));
    assert.match(after.emailIndex('bob@acme.test'), /^[0-9a-f]{64}$/);
    assert.deepEqual(after.emailIndexes('bob@acme.test'), [
      after.emailIndex('bob@acme.test'),
      before.emailIndex('bob@acme.test'),
    ]);
    assert.notEqual(after.keyId, before.keyId);
  });
});

describe('Feature: the Supabase store calls the gateway RPCs with the secret key', () => {
  const store = (fetchImpl, key = SECRET_KEY) =>
    createSupabaseOrganizationRecords({
      url: PROJECT,
      key,
      codec: createRecordCodec({ key: TEST_KEY }),
      issuer: ISSUER,
      fetchImpl,
    });

  it('Scenario: Given a new invitation, then one RPC carries only sealed people with the secret key in apikey alone, and its answer is read back in clear', async () => {
    const { fetchImpl, calls } = recorder((_url, options) =>
      answer(200, createdRow(JSON.parse(options.body).p)),
    );
    const item = await store(fetchImpl).createInvitation(NEW_INVITATION);
    assert.equal(calls.length, 1);
    const [call] = calls;
    assert.equal(call.url, `${PROJECT}/rest/v1/rpc/threatlint_gateway_create_invitation`);
    assert.equal(call.options.headers.apikey, SECRET_KEY);
    assert.equal(call.options.headers.Authorization, undefined);
    assert.equal(call.options.redirect, 'error');
    const sent = JSON.stringify(call.body);
    for (const secret of ['bob@acme.test', 'Alice Admin', 'Acme Security'])
      assert.ok(!sent.includes(secret), secret);
    assert.equal(call.body.p.issuer, ISSUER);
    assert.equal(call.body.p.organization.slug, 'acme');
    assert.deepEqual(call.body.p.limits, NEW_INVITATION.limits);
    assert.equal(call.body.p.emailIndexes.length, 1);
    assert.deepEqual(item, {
      id: NEW_INVITATION.invitation.id,
      organizationId: ACME.organizationId,
      email: 'bob@acme.test',
      role: 'viewer',
      invitedBy: { issuer: ISSUER, subject: 'github|admin', displayName: 'Alice Admin' },
      createdAt: 1000,
      expiresAt: 2000,
      status: 'pending',
      tokenId: NEW_INVITATION.token.id,
    });
  });

  it('Scenario: Given a legacy service_role key, then it also goes in Authorization', async () => {
    const legacy = jwt({ role: 'service_role' });
    const { fetchImpl, calls } = recorder(() => answer(200, []));
    await store(fetchImpl, legacy).listOpen({ organizationId: ACME.organizationId, at: 1 });
    assert.equal(calls[0].options.headers.Authorization, `Bearer ${legacy}`);
  });

  it('Scenario: Given each answer the project can give, then a known refusal keeps its code and anything else is 503 invitation_store_unavailable without the request in it', async () => {
    for (const [name, respond, expected] of [
      [
        'a known refusal',
        () => answer(400, { code: 'P0001', message: 'invitation_exists: already pending' }),
        { refusal: 'invitation_exists' },
      ],
      [
        'the email budget',
        () => answer(400, { code: 'P0001', message: 'invitation_email_budget:120: sent' }),
        { refusal: 'invitation_email_budget', retryAfter: 120 },
      ],
      [
        'a hard delete refusal',
        () => answer(400, { code: 'P0001', message: 'hard_delete_refused: never' }),
        { code: 'invitation_store_unavailable', status: 503, retryAfter: 5 },
      ],
      [
        'a missing migration',
        () => answer(404, { code: 'PGRST202', message: 'Could not find the function' }),
        { code: 'invitation_store_unavailable', status: 503 },
      ],
      [
        'a refused key',
        () => answer(401, { message: 'Invalid API key' }),
        { code: 'invitation_store_unavailable', status: 503 },
      ],
      [
        'a lock wait',
        () => answer(500, { code: '55P03', message: 'lock timeout' }),
        { code: 'invitation_store_unavailable', status: 503 },
      ],
      [
        'no answer',
        () => {
          throw new TypeError('fetch failed');
        },
        { code: 'invitation_store_unavailable', status: 503 },
      ],
    ])
      await assert.rejects(
        store(recorder(respond).fetchImpl).createInvitation(NEW_INVITATION),
        error => {
          for (const [key, value] of Object.entries(expected))
            assert.equal(error[key], value, `${name}: ${key}`);
          assert.ok(!error.message.includes('bob@acme.test'), name);
          if (error.code === 'invitation_store_unavailable')
            assert.equal(
              error.message,
              "Threatlint's database did not answer. Try again in a few seconds.",
            );
          return true;
        },
      );
  });
});

describe('Feature: a gateway gets the store its settings allow', () => {
  it('Scenario: Given each origin and setting, then injected records win, a complete project is Supabase, loopback development keeps the document, and anything else refuses with what to configure', async t => {
    const records = { available: true };
    for (const [origin, env, store] of [
      ['https://app.threatlint.dev', ENV, 'supabase'],
      ['http://127.0.0.1:3000', {}, 'document'],
      ['https://app.threatlint.dev', {}, 'unavailable'],
      [
        'https://app.threatlint.dev',
        { ...ENV, THREATLINT_SUPABASE_ENCRYPTION_KEY: '' },
        'unavailable',
      ],
    ]) {
      const chosen = createOrganizationRecords({
        env,
        origin,
        directory: directory(t),
        issuer: ISSUER,
        fetchImpl: () => {
          throw new Error('no network');
        },
      });
      assert.equal(chosen.store, store, `${origin} ${Object.keys(env)}`);
      assert.equal(chosen.available, store !== 'unavailable');
      if (store === 'unavailable')
        await assert.rejects(chosen.createInvitation(NEW_INVITATION), error => {
          assert.equal(error.status, 503);
          assert.equal(error.code, 'invitation_store_unavailable');
          assert.ok(
            env.THREATLINT_SUPABASE_SECRET_KEY
              ? error.message.includes('THREATLINT_SUPABASE_ENCRYPTION_KEY is not set')
              : error.message === NOT_CONFIGURED,
          );
          return true;
        });
    }
    assert.equal(createOrganizationRecords({ env: ENV, records }), records);
  });

  it('Scenario: Given a development store, then its key file is made only with its first invitation, and a stored invitation without its key is refused and preserved', async t => {
    const root = directory(t);
    const open = () =>
      createOrganizationRecords({
        env: {},
        origin: 'http://localhost:3000',
        directory: root,
        issuer: ISSUER,
      });
    const keyFile = path.join(root, 'management', 'invitations.key');
    const records = open();
    assert.deepEqual(await records.listOpen({ organizationId: ACME.organizationId, at: 1 }), []);
    assert.equal(fs.existsSync(keyFile), false);
    await records.createInvitation(NEW_INVITATION);
    assert.equal(fs.readFileSync(keyFile).length, 32);
    assert.equal(
      (await open().listOpen({ organizationId: ACME.organizationId, at: 1500 }))[0].email,
      'bob@acme.test',
    );
    const file = path.join(root, 'management', 'invitations.json');
    const stored = fs.readFileSync(file, 'utf8');
    fs.rmSync(keyFile);
    assert.throws(
      open,
      /The invitation encryption key is unavailable; existing data was preserved/,
    );
    assert.equal(fs.existsSync(keyFile), false);
    assert.equal(fs.readFileSync(file, 'utf8'), stored);
  });

  it('Scenario: Given an earlier gateway kept invitations in its document, when Supabase is configured, then they are imported once, sealed with the project key, and the document is marked exported', async t => {
    const root = directory(t);
    await createOrganizationRecords({
      env: {},
      origin: 'http://localhost:3000',
      directory: root,
      issuer: ISSUER,
    }).createInvitation(NEW_INVITATION);
    const { fetchImpl, calls } = recorder((url, options) => {
      const { p } = JSON.parse(options.body);
      return answer(
        200,
        url.endsWith('import_invitations') ? { imported: p.invitations.length } : {},
      );
    });
    const records = createOrganizationRecords({
      env: ENV,
      origin: 'https://app.threatlint.dev',
      directory: root,
      issuer: ISSUER,
      fetchImpl,
    });
    assert.equal(await records.importLegacy(), 1);
    assert.deepEqual(
      calls.map(call => call.url.split('/').at(-1)),
      ['threatlint_gateway_save_organizations', 'threatlint_gateway_import_invitations'],
    );
    const [imported] = calls[1].body.p.invitations;
    const codec = createRecordCodec({ key: TEST_KEY });
    assert.equal(
      codec.open(imported.emailCiphertext, binding('invitations', 'email_ciphertext', imported.id)),
      'bob@acme.test',
    );
    assert.equal(imported.emailIndex, codec.emailIndex('bob@acme.test'));
    assert.deepEqual(
      imported.events.map(event => event.event),
      ['created'],
    );
    assert.equal(imported.tokens[0].tokenHash, NEW_INVITATION.token.hash);
    const saved = JSON.parse(
      fs.readFileSync(path.join(root, 'management', 'invitations.json'), 'utf8'),
    );
    assert.equal(saved.exported.to, 'supabase');
    assert.equal(await records.importLegacy(), 0);
    assert.equal(calls.length, 2);
  });
});
