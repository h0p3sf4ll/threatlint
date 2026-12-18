'use strict';

/**
 * The web gateway records organizations, members and invitations in the team library's Supabase
 * project (lib/supabase-directory.cjs): each request, the values it sends, the answers, the
 * failures and the hourly backfill, against a fake Supabase transport. Nothing leaves the machine.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createSupabaseDirectory } = require('../lib/supabase-directory.cjs');

const PROJECT = 'https://abcdefghijklmnopqrst.supabase.co';
const SECRET = 'sb_secret_fixture-0123456789';
const LEGACY = [{ alg: 'HS256', typ: 'JWT' }, { role: 'service_role' }, 'signature']
  .map(part =>
    typeof part === 'string' ? part : Buffer.from(JSON.stringify(part)).toString('base64url'),
  )
  .join('.');
const ISSUER = 'https://tenant.example.com/';
const COMPANY = Object.freeze({
  slug: 'acme-0123456789abcdef',
  name: 'Acme',
  organizationId: 'org_acme1',
});
const ALICE = Object.freeze({
  issuer: ISSUER,
  subject: 'github|alice',
  email: 'alice@example.com',
  displayName: 'Alice',
});
const ADMIN = Object.freeze({ issuer: ISSUER, subject: 'github|admin' });

/** A fake PostgREST: answer(request) gives the Response; every request is kept with its signal. */
function supabaseFixture(answer = () => Response.json({ status: 'created' })) {
  const requests = [];
  async function fetch(input, init = {}) {
    const request = {
      url: String(input),
      method: init.method,
      headers: { ...init.headers },
      body: init.body === undefined ? undefined : JSON.parse(init.body),
      redirect: init.redirect,
      signal: init.signal,
    };
    requests.push(request);
    return answer(request);
  }
  return { fetch, requests };
}

function directoryWith(answer, options = {}) {
  const supabase = supabaseFixture(answer);
  return {
    supabase,
    directory: createSupabaseDirectory({
      url: PROJECT,
      key: SECRET,
      fetchImpl: supabase.fetch,
      ...options,
    }),
  };
}

/** A createCompanies-shaped registry: list() gives public companies, get(slug) the full one. */
function companiesOf(values) {
  return {
    list: () => values.map(({ slug, name }) => ({ slug, name })),
    get: slug => values.find(value => value.slug === slug) || null,
  };
}

/** Each method with its arguments, the function it calls and an answer it accepts. */
const CALLS = [
  [
    'recordOrganization',
    { organizationId: COMPANY.organizationId, slug: COMPANY.slug, name: COMPANY.name },
    'threatlint_directory_record_organization',
    { status: 'created' },
  ],
  [
    'recordMember',
    { organization: COMPANY, member: ALICE, role: 'analyst', by: ADMIN },
    'threatlint_directory_record_member',
    { status: 'existing' },
  ],
  [
    'removeMember',
    { organizationId: COMPANY.organizationId, member: ALICE, by: ADMIN },
    'threatlint_directory_remove_member',
    { status: 'removed' },
  ],
  [
    'syncMembers',
    { organization: COMPANY, members: [], listedAt: 1, by: ADMIN },
    'threatlint_directory_sync_members',
    { status: 'synced', created: 0, updated: 0, removed: 0, existing: 0 },
  ],
  [
    'recordInvitation',
    {
      id: 'inv_1',
      organization: COMPANY,
      email: 'invitee@example.com',
      role: 'viewer',
      invitedBy: ADMIN,
      status: 'pending',
      expiresAt: 1_900_000_000_000,
    },
    'threatlint_directory_record_invitation',
    { status: 'recorded' },
  ],
];

describe('Feature: the Supabase directory requests', () => {
  it('Scenario: Given a secret key, then each method posts its function with {p}, the key in apikey only, no redirects and a timeout', async () => {
    for (const [method, input, name, answer] of CALLS) {
      const { directory, supabase } = directoryWith(() => Response.json(answer));
      await directory[method](input);
      assert.equal(supabase.requests.length, 1, method);
      const [request] = supabase.requests;
      assert.equal(request.url, `${PROJECT}/rest/v1/rpc/${name}`);
      assert.equal(request.method, 'POST');
      assert.equal(request.redirect, 'error');
      assert.deepEqual(request.headers, {
        apikey: SECRET,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      });
      assert.deepEqual(Object.keys(request.body), ['p'], method);
      assert.ok(request.signal instanceof AbortSignal, method);
    }
  });

  it('Scenario: Given a legacy service_role key, then it is sent as apikey and as the bearer token', async () => {
    const { directory, supabase } = directoryWith(() => Response.json({ status: 'absent' }), {
      key: LEGACY,
    });
    await directory.removeMember({ organizationId: COMPANY.organizationId, member: ALICE });
    assert.equal(supabase.requests[0].headers.apikey, LEGACY);
    assert.equal(supabase.requests[0].headers.Authorization, `Bearer ${LEGACY}`);
  });

  it('Scenario: Given a slow project, then a call gives up after 5 seconds, and a member sync after 30', async t => {
    const timeouts = [];
    const real = AbortSignal.timeout;
    t.mock.method(AbortSignal, 'timeout', ms => {
      timeouts.push(ms);
      return real.call(AbortSignal, ms);
    });
    for (const [method, input, , answer] of CALLS)
      await directoryWith(() => Response.json(answer)).directory[method](input);
    assert.deepEqual(timeouts, [5000, 5000, 5000, 30_000, 5000]);
  });

  it('Scenario: Given the gateway shuts down, then its signal ends a call in progress', async () => {
    const shutdown = new AbortController();
    const { directory } = directoryWith(
      request =>
        new Promise((resolve, reject) =>
          request.signal.addEventListener('abort', () => reject(request.signal.reason)),
        ),
      { signal: shutdown.signal },
    );
    const pending = directory.recordMember({
      organization: COMPANY,
      member: ALICE,
      role: 'viewer',
    });
    shutdown.abort();
    await assert.rejects(pending, { code: 'supabase_directory_failed', reason: 'network' });
  });

  it('Scenario: Given camelCase input, then the project receives snake_case values and epoch milliseconds', async () => {
    const { directory, supabase } = directoryWith(request =>
      Response.json(
        request.url.endsWith('sync_members')
          ? { status: 'synced', created: 1, updated: 0, removed: 2, existing: 3 }
          : request.url.endsWith('invitation')
            ? { status: 'recorded' }
            : { status: 'created' },
      ),
    );
    await directory.recordOrganization({
      ...COMPANY,
      source: 'created',
      creator: { issuer: ISSUER, subject: 'github|alice' },
    });
    await directory.recordMember({
      organization: COMPANY,
      member: ALICE,
      role: 'analyst',
      by: ADMIN,
    });
    assert.deepEqual(
      await directory.syncMembers({
        organization: COMPANY,
        members: [{ ...ALICE, userId: 'u1', role: 'viewer' }],
        listedAt: 1_800_000_000_000,
        by: null,
      }),
      { created: 1, updated: 0, removed: 2, existing: 3 },
    );
    await directory.recordInvitation({
      id: 'inv_1',
      organization: COMPANY,
      email: ' Invitee@Example.com ',
      role: 'viewer',
      invitedBy: ADMIN,
      status: 'pending',
      expiresAt: 1_900_000_000_000,
      actor: ADMIN,
    });
    const organization = { id: 'org_acme1', slug: 'acme-0123456789abcdef', name: 'Acme' };
    const alice = {
      issuer: ISSUER,
      subject: 'github|alice',
      email: 'alice@example.com',
      display_name: 'Alice',
    };
    assert.deepEqual(
      supabase.requests.map(request => request.body.p),
      [
        {
          id: 'org_acme1',
          slug: 'acme-0123456789abcdef',
          name: 'Acme',
          source: 'created',
          creator: { issuer: ISSUER, subject: 'github|alice' },
        },
        { organization, member: alice, role: 'analyst', by: ADMIN },
        {
          organization,
          members: [{ ...alice, role: 'viewer' }],
          listed_at: 1_800_000_000_000,
        },
        {
          id: 'inv_1',
          organization,
          email: 'Invitee@Example.com',
          role: 'viewer',
          invited_by: ADMIN,
          status: 'pending',
          expires_at: 1_900_000_000_000,
          actor: ADMIN,
        },
      ],
    );
  });

  it('Scenario: Given contact values with controls, spaces, long text or an invalid email, then they are cleaned, cut on code points or omitted', async () => {
    const { directory, supabase } = directoryWith(() => Response.json({ status: 'created' }));
    const members = [
      { displayName: ' Ali\u0000ce\u0085 Smith\u007f ', email: ' alice@example.com\t' },
      { displayName: `${'a'.repeat(79)}\u{1F600}tail`, email: 'not-an-email' },
      { displayName: `${'b'.repeat(79)}\ud800`, email: `${'c'.repeat(250)}@example.com` },
      { displayName: '\u0000\u0090 ', email: '' },
      { displayName: 42, email: 'bob\u0085@example.com' },
      { displayName: '', email: 'eve@exa\ud800mple.com' },
    ];
    for (const [index, member] of members.entries())
      await directory.recordMember({
        organization: COMPANY,
        member: { issuer: ISSUER, subject: `github|${index}`, ...member },
        role: 'viewer',
      });
    const sent = supabase.requests.map(request => request.body.p.member);
    assert.deepEqual(sent[0], {
      issuer: ISSUER,
      subject: 'github|0',
      email: 'alice@example.com',
      display_name: 'Ali ce  Smith',
    });
    assert.equal(sent[1].display_name, `${'a'.repeat(79)}\u{1F600}`);
    assert.equal(Array.from(sent[1].display_name).length, 80);
    assert.equal(sent[1].email, undefined);
    assert.equal(sent[2].display_name, `${'b'.repeat(79)}\ufffd`);
    assert.ok(sent[2].display_name.isWellFormed());
    assert.equal(sent[2].email, undefined);
    for (const value of sent.slice(3))
      assert.deepEqual(Object.keys(value), ['issuer', 'subject'], JSON.stringify(value));
  });

  it('Scenario: Given an unknown actor or expiry, then the key is left out rather than sent empty', async () => {
    const { directory, supabase } = directoryWith(request =>
      Response.json({ status: request.url.endsWith('invitation') ? 'unchanged' : 'absent' }),
    );
    await directory.removeMember({
      organizationId: COMPANY.organizationId,
      member: { ...ALICE },
      by: null,
    });
    await directory.recordInvitation({
      id: 'inv_2',
      organization: COMPANY,
      email: 'invitee@example.com',
      role: 'viewer',
      invitedBy: ADMIN,
      status: 'accepted',
      expiresAt: null,
      actor: { issuer: ISSUER },
    });
    assert.deepEqual(supabase.requests[0].body.p, {
      organization_id: 'org_acme1',
      member: { issuer: ISSUER, subject: 'github|alice' },
    });
    assert.deepEqual(Object.keys(supabase.requests[1].body.p).sort(), [
      'email',
      'id',
      'invited_by',
      'organization',
      'role',
      'status',
    ]);
  });
});

describe('Feature: the Supabase directory answers', () => {
  it("Scenario: Given each function's answers, then each method resolves them", async () => {
    const cases = [
      ['recordOrganization', CALLS[0][1], ['created', 'existing']],
      ['recordMember', CALLS[1][1], ['created', 'existing', 'updated']],
      ['removeMember', CALLS[2][1], ['removed', 'absent']],
      ['recordInvitation', CALLS[4][1], ['recorded', 'unchanged']],
    ];
    for (const [method, input, statuses] of cases)
      for (const status of statuses) {
        const { directory } = directoryWith(() => Response.json({ status }));
        assert.equal(await directory[method](input), status, `${method} ${status}`);
      }
  });

  it('Scenario: Given a refusal, a network error, a timeout, a project without 0002 or a bad answer, then a supabase_directory_failed error names the reason and no value that was sent', async () => {
    const cases = [
      [
        () =>
          Response.json(
            {
              code: 'P0001',
              message: 'directory_invalid: subject is not valid',
              details: 'secret-person@example.com',
            },
            { status: 400 },
          ),
        'refused:directory_invalid',
      ],
      [
        () =>
          Response.json(
            { code: 'P0001', message: 'secret-person@example.com is not allowed' },
            { status: 400 },
          ),
        'HTTP 400',
      ],
      [
        () =>
          Response.json(
            { code: 'PGRST202', message: 'Could not find the function' },
            { status: 404 },
          ),
        'not_migrated',
      ],
      [
        () => Response.json({ code: 'PGRST301', message: 'JWT expired' }, { status: 401 }),
        'HTTP 401',
      ],
      [() => new Response('not json', { status: 502 }), 'HTTP 502'],
      [() => new Response('not json', { status: 200 }), 'bad_answer'],
      [() => Response.json({ status: 'gone' }), 'bad_answer'],
      [() => Response.json(['created']), 'bad_answer'],
      [
        () => {
          throw new TypeError('fetch failed');
        },
        'network',
      ],
      [
        () => {
          throw Object.assign(new Error('timed out'), { name: 'TimeoutError' });
        },
        'timeout',
      ],
    ];
    for (const [answer, reason] of cases) {
      const { directory } = directoryWith(answer);
      await assert.rejects(
        directory.recordMember({
          organization: { ...COMPANY, name: 'Secret Org' },
          member: {
            issuer: ISSUER,
            subject: 'github|secret-subject',
            email: 'secret-person@example.com',
            displayName: 'Secret Person',
          },
          role: 'analyst',
        }),
        error =>
          error.code === 'supabase_directory_failed' &&
          error.reason === reason &&
          !/secret|Secret|sb_secret/.test(error.message) &&
          error.message === `The Supabase directory did not record it (${reason})`,
        reason,
      );
    }
  });

  it('Scenario: Given a member sync answers without its counts, then it is a bad answer', async () => {
    for (const answer of [
      { status: 'synced' },
      { status: 'synced', created: 1, updated: 0, removed: -1, existing: 0 },
      { status: 'created', created: 0, updated: 0, removed: 0, existing: 0 },
    ]) {
      const { directory } = directoryWith(() => Response.json(answer));
      await assert.rejects(
        directory.syncMembers({ organization: COMPANY, members: [], listedAt: 1 }),
        { code: 'supabase_directory_failed', reason: 'bad_answer' },
        JSON.stringify(answer),
      );
    }
  });

  it('Scenario: Given no fetch, then the directory cannot be created', () => {
    assert.throws(
      () => createSupabaseDirectory({ url: PROJECT, key: SECRET, fetchImpl: null }),
      TypeError,
    );
  });
});

describe('Feature: the Supabase directory backfill', () => {
  const ACME = COMPANY;
  const GLOBEX = Object.freeze({
    slug: 'globex-0123456789abcdef',
    name: 'Globex',
    organizationId: 'org_globex1',
  });

  it('Scenario: Given known organizations, then each is recorded once as registered, and again after a rename', async () => {
    const { directory, supabase } = directoryWith(() => Response.json({ status: 'existing' }));
    const logged = [];
    const log = line => logged.push(line);
    assert.deepEqual(await directory.backfill(companiesOf([ACME, GLOBEX]), { log }), {
      recorded: 2,
      failed: 0,
    });
    assert.deepEqual(
      supabase.requests.map(request => request.body.p),
      [
        { id: 'org_acme1', slug: ACME.slug, name: 'Acme', source: 'registered' },
        { id: 'org_globex1', slug: GLOBEX.slug, name: 'Globex', source: 'registered' },
      ],
    );
    assert.deepEqual(await directory.backfill(companiesOf([ACME, GLOBEX]), { log }), {
      recorded: 0,
      failed: 0,
    });
    assert.equal(supabase.requests.length, 2);
    const renamed = { ...GLOBEX, name: 'Globex Corporation' };
    assert.deepEqual(await directory.backfill(companiesOf([ACME, renamed]), { log }), {
      recorded: 1,
      failed: 0,
    });
    assert.deepEqual(supabase.requests[2].body.p, {
      id: 'org_globex1',
      slug: GLOBEX.slug,
      name: 'Globex Corporation',
      source: 'registered',
    });
    assert.deepEqual(logged, []);
  });

  it('Scenario: Given a refusal for one organization, then the others are recorded, the failure is logged once without names, and the next run tries it again', async () => {
    let refuse = true;
    const { directory, supabase } = directoryWith(request =>
      refuse && request.body.p.id === 'org_acme1'
        ? Response.json(
            { code: 'P0001', message: 'directory_invalid: name is not valid' },
            { status: 400 },
          )
        : Response.json({ status: 'created' }),
    );
    const logged = [];
    const log = line => logged.push(line);
    assert.deepEqual(await directory.backfill(companiesOf([ACME, GLOBEX]), { log }), {
      recorded: 1,
      failed: 1,
    });
    assert.deepEqual(logged, [
      'Supabase directory: 1 organization(s) are not recorded yet (refused:directory_invalid); tried again within the hour.',
    ]);
    assert.doesNotMatch(logged[0], /Acme|acme|Globex|org_/);
    refuse = false;
    assert.deepEqual(await directory.backfill(companiesOf([ACME, GLOBEX]), { log }), {
      recorded: 1,
      failed: 0,
    });
    assert.deepEqual(
      supabase.requests.map(request => request.body.p.id),
      ['org_acme1', 'org_globex1', 'org_acme1'],
    );
  });

  it('Scenario: Given an unreachable project, then the run stops at the first failure and counts the rest', async () => {
    const { directory, supabase } = directoryWith(() => {
      throw new TypeError('fetch failed');
    });
    const logged = [];
    assert.deepEqual(
      await directory.backfill(companiesOf([ACME, GLOBEX]), { log: line => logged.push(line) }),
      { recorded: 0, failed: 2 },
    );
    assert.equal(supabase.requests.length, 1);
    assert.deepEqual(logged, [
      'Supabase directory: 2 organization(s) are not recorded yet (network); tried again within the hour.',
    ]);
  });

  it('Scenario: Given a project without migration 0002, then the operator is told to apply it', async () => {
    const { directory } = directoryWith(() =>
      Response.json({ code: 'PGRST202', message: 'Could not find the function' }, { status: 404 }),
    );
    const logged = [];
    assert.deepEqual(
      await directory.backfill(companiesOf([ACME, GLOBEX]), { log: line => logged.push(line) }),
      { recorded: 0, failed: 2 },
    );
    assert.deepEqual(logged, [
      "Supabase directory: the team library's project has not applied deploy/supabase/migrations/0002_threatlint_history_encryption_directory.sql. Organization creation and member adds answer 503 until it is applied.",
    ]);
  });

  it('Scenario: Given a run in progress, when another starts, then they share one run', async () => {
    let release;
    const gate = new Promise(resolve => {
      release = resolve;
    });
    const { directory, supabase } = directoryWith(async () => {
      await gate;
      return Response.json({ status: 'created' });
    });
    const log = () => {};
    const first = directory.backfill(companiesOf([ACME]), { log });
    const second = directory.backfill(companiesOf([ACME]), { log });
    assert.equal(first, second);
    release();
    assert.deepEqual(await first, { recorded: 1, failed: 0 });
    assert.equal(supabase.requests.length, 1);
  });
});
