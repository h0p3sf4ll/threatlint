'use strict';

/**
 * Feature: the GitHub access service of a project (deploy/supabase/functions/threatlint-github) asks
 * GitHub who is a member of a linked organization, and counts an answer only when it is certain.
 * It runs here in Node with the GitHub and the database of helpers/github-app-stub.cjs; nothing
 * leaves the machine and nothing waits.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');
const {
  APP_ID,
  HANG,
  PRIVATE_KEY,
  PRIVATE_KEY_PKCS8,
  SECRET_KEY,
  linkOf,
  refusal,
  startGithubProject,
} = require('./helpers/github-app-stub.cjs');
const { ALICE_GITHUB, KEY: PUBLISHABLE, OCTOCAT } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB, CAROL_GITHUB } = require('./helpers/supabase-orgs-fake.cjs');

const ME = Number(OCTOCAT.githubId);
const MINUTE = 60_000;
const MEMBERSHIP = /^\/orgs\/[^/]+\/memberships\//;
const USER = /^\/user\//;
const LIST = /^\/app\/installations\?/;
const ALONE = /^\/app\/installations\/\d+$/;
const TOKENS = /access_tokens$/;
const INSTALLED = /^\/orgs\/[^/]+\/installation$/;
const ORG = 'org_acme';
const base64 = text => Buffer.from(text).toString('base64');
const codeOf = ({ status, body }) => [status, /^(\w+): /.exec(body.message)?.[1] ?? body.code];

/** The GitHub organization acme with the octocat in it, linked, and the octocat to be asked about. */
async function acmeProject(options) {
  const project = await startGithubProject(options);
  const acme = project.github.organization({ login: 'acme' });
  project.github.member(acme, OCTOCAT);
  const link = linkOf(acme, OCTOCAT);
  project.database.links = [link];
  /** Answers GitHub's requests that match with said, or with what it returns; times: only so often. */
  project.answer = (pattern, said, times = Infinity) => {
    let left = times;
    project.github.answers.push(call => {
      if (!pattern.test(call.path) || left <= 0) return null;
      left -= 1;
      return typeof said === 'function' ? said(call) : said;
    });
  };
  const recorded = () => project.database.argsOf('svc_github_record');
  return { ...project, project, acme, link, recorded };
}
/** Who the recorded checks name, with what GitHub said of each. */
const membersIn = record =>
  Object.fromEntries(record.p_checks.map(({ githubId, member }) => [githubId, member]));

describe('Feature: the GitHub access service', () => {
  it('Scenario: Given the App’s key in each form, when the status is asked, then GitHub takes the signature and the App is named with its install page', async () => {
    for (const privateKey of [
      PRIVATE_KEY,
      PRIVATE_KEY.replaceAll('\n', '\r\n'),
      PRIVATE_KEY_PKCS8,
      base64(PRIVATE_KEY),
      ` ${base64(PRIVATE_KEY_PKCS8)}\n`,
    ]) {
      const { ask, github, clock } = await startGithubProject({ privateKey });
      const expected = {
        ready: true,
        app: {
          name: 'Threatlint Acme',
          installUrl: 'https://github.com/apps/threatlint-acme/installations/new',
        },
      };
      assert.deepEqual(await ask({ action: 'status' }), { status: 200, body: expected });
      const [{ claims, headers }] = github.calls;
      const seconds = clock.now() / 1000;
      assert.deepEqual(claims, { iat: seconds - 60, exp: seconds + 540, iss: String(APP_ID) });
      assert.deepEqual(
        ['accept', 'user-agent', 'x-github-api-version'].map(name => headers.get(name)),
        ['application/vnd.github+json', 'threatlint-github', '2022-11-28'],
      );
      clock.at += 59 * MINUTE;
      await ask({ action: 'status' });
      assert.equal(github.calls.length, 1);
      clock.at += 2 * MINUTE;
      await ask({ action: 'status' });
      assert.equal(github.calls.length, 2);
    }
  });

  it('Scenario: Given settings that are missing or unusable, when anything is asked, then it says that it is not configured and asks nobody', async t => {
    const logged = t.mock.method(console, 'error', () => {});
    for (const settings of [
      { appId: '' },
      { appId: 'Iv1.example' },
      { privateKey: '' },
      { privateKey: 'not a key' },
      { privateKey: base64('not a key') },
      { privateKey: PRIVATE_KEY.replace(/\n[^\n]{20}/, '\n') },
      { secretKeys: '', serviceRoleKey: '' },
      { secretKeys: JSON.stringify({ default: PUBLISHABLE }) },
    ]) {
      const { ask, github, database } = await startGithubProject(settings);
      for (const body of [
        { action: 'status' },
        { action: 'check', scope: 'mine' },
        { action: 'connect', organization: ORG, githubOrganization: 'acme' },
      ])
        assert.deepEqual(codeOf(await ask(body)), [503, 'not_configured']);
      assert.deepEqual([github.calls.length, database.calls.length], [0, 0]);
    }
    assert.equal(logged.mock.callCount(), 0);
  });

  it('Scenario: Given a key that GitHub does not take, or an answer about the App in another form, when the status is asked, then it is not ready', async () => {
    const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const privateKey = other.export({ type: 'pkcs1', format: 'pem' });
    const { ask } = await startGithubProject({ privateKey });
    assert.deepEqual(codeOf(await ask({ action: 'status' })), [503, 'not_configured']);
    for (const body of [{ slug: '../evil', name: 'x' }, { slug: 'x' }, [], 'x']) {
      const { answer, project } = await acmeProject();
      answer(/^\/app$/, { body });
      assert.deepEqual(codeOf(await project.ask({ action: 'status' })), [503, 'unavailable']);
    }
  });

  it('Scenario: Given requests that are not as they must be, when they are sent, then each is refused before the database or GitHub is asked', async () => {
    const { ask, database, github } = await startGithubProject();
    const connect = change => ({
      ...{ action: 'connect', organization: ORG, githubOrganization: 'acme', ...change },
    });
    for (const [body, status, options] of [
      [null, 405, { method: 'GET' }],
      [{ action: 'status' }, 401, { person: null }],
      [{ action: 'status' }, 403, { headers: { origin: 'https://acme.example' } }],
      ['x'.repeat(17 * 1024), 413],
      ['{', 400],
      [[], 400],
      [{ action: 'toString' }, 400],
      [{ action: 'check' }, 400],
      [{ action: 'check', scope: 'everyone' }, 400],
      [connect({ organization: '../x' }), 400],
      [connect({ organization: undefined }), 400],
      [connect({ role: 'owner' }), 400],
      [connect({ role: null }), 400],
      ...['../app', 'acme/../../app', 'a%2Fb', '-acme', 'acme?x=1', 'a'.repeat(40), '', 5].map(
        githubOrganization => [connect({ githubOrganization }), 400],
      ),
    ]) {
      const answer = await ask(body, options);
      assert.equal(answer.status, status, JSON.stringify([body, answer]));
    }
    assert.deepEqual([github.calls.length, database.calls.length], [0, 0]);
  });

  it('Scenario: Given a request that names someone else, when it is sent, then the actor is whom the database knows by the caller’s own token', async () => {
    const { ask, database, github } = await acmeProject();
    github.member(github.organizations[0], OCTOCAT, { role: 'admin' });
    const forged = { actor: 1, githubId: 1, p_actor: 1, people: [1] };
    await ask({ action: 'check', scope: 'mine', ...forged });
    await ask({ action: 'connect', organization: ORG, githubOrganization: 'acme', ...forged });
    const actors = database.calls.flatMap(({ args }) => args.p_actor ?? []);
    assert.deepEqual([...new Set(actors)], [ME]);
    for (const { name, headers } of database.calls)
      assert.deepEqual(
        [headers.get('authorization'), headers.get('apikey')],
        name === 'threatlint_github_caller'
          ? [`Bearer caller-token-${ME}`, PUBLISHABLE]
          : [null, SECRET_KEY],
      );
  });

  it('Scenario: Given someone the database refuses, when they ask for anything, then they get its refusal and nobody else is asked', async () => {
    const { ask, database, github } = await acmeProject();
    for (const [status, code, message] of [
      [401, 'PGRST303', 'JWT expired'],
      [403, '42501', 'not_signed_in: sign in to Threatlint with GitHub'],
      [404, 'PGRST202', 'Could not find the function'],
      [400, 'P0001', 'limit: try again in a moment'],
    ]) {
      database.rpc.threatlint_github_caller = () => refusal(status, code, message);
      for (const body of [
        { action: 'status' },
        { action: 'check', scope: 'all' },
        { action: 'connect', organization: ORG, githubOrganization: 'acme' },
      ])
        assert.deepEqual(await ask(body), { status, body: { code, message } });
    }
    assert.equal(github.calls.length, 0);
    assert.ok(database.calls.every(({ name }) => name === 'threatlint_github_caller'));
  });

  it('Scenario: Given each form of the project’s own key, when the database is asked as the service, then a new key is sent as apikey only and the older one also as a token', async () => {
    const legacy = 'eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.c2lnbmF0dXJl';
    for (const [settings, apikey, authorization] of [
      [{ secretKeys: `{"other":"sb_secret_b","default":"sb_secret_a"}` }, 'sb_secret_a', null],
      [{ secretKeys: `{"only":"sb_secret_b"}` }, 'sb_secret_b', null],
      [{ secretKeys: '', serviceRoleKey: legacy }, legacy, `Bearer ${legacy}`],
      [{ secretKeys: '{}', serviceRoleKey: legacy }, legacy, `Bearer ${legacy}`],
    ]) {
      const { project, database } = await acmeProject(settings);
      assert.equal((await project.check()).status, 200);
      const { headers } = database.calls.at(-1);
      assert.deepEqual(
        [headers.get('apikey'), headers.get('authorization')],
        [apikey, authorization],
      );
    }
  });

  it('Scenario: Given checks and connections that work and that fail, when all that was said is searched, then the caller’s token never reached GitHub, and no token or key of GitHub reached the database, an answer or a log', async t => {
    const logged = [];
    t.mock.method(console, 'error', (...parts) => logged.push(parts.join(' ')));
    const { project, answer, acme, github, database } = await acmeProject();
    github.member(acme, OCTOCAT, { role: 'admin' });
    const connect = { action: 'connect', organization: ORG, githubOrganization: 'acme' };
    const said = [await project.check(), await project.ask(connect)];
    answer(MEMBERSHIP, ({ token }) => ({ status: 500, body: { message: token } }));
    said.push(await project.check('all'), await project.ask(connect));
    answer(/./, () => {
      throw new Error(PRIVATE_KEY);
    });
    await project.restart();
    said.push(await project.check(), await project.ask({ action: 'status' }));
    database.rpc.threatlint_github_caller = () => {
      throw new Error(PRIVATE_KEY);
    };
    said.push(await project.check());
    const toDatabase = database.calls.map(({ args, headers }) => [args, [...headers]]);
    const told = JSON.stringify([said, logged, toDatabase]);
    for (const { token } of github.calls) assert.equal(told.includes(token), false);
    assert.doesNotMatch(told, /ghs_|PRIVATE KEY/);
    assert.equal(JSON.stringify([said, logged]).includes(SECRET_KEY), false);
    assert.ok(github.calls.length > 5);
    for (const { headers, path } of github.calls)
      assert.doesNotMatch(JSON.stringify([[...headers], path]), /caller-token|sb_/);
  });
});

describe('Feature: how an answer of GitHub counts', () => {
  const user = { id: ME, login: OCTOCAT.login };
  const membership = (acme, change) => ({
    body: { state: 'active', role: 'member', user, organization: { id: acme.id }, ...change },
  });
  const ANSWERS = [
    ['an active member', acme => membership(acme), true],
    ['an owner', acme => membership(acme, { role: 'admin' }), true],
    ['a pending invitation', acme => membership(acme, { state: 'pending' }), false],
    ['a billing manager', acme => membership(acme, { role: 'billing_manager' }), false],
    ['another account of that name', acme => membership(acme, { user: { id: 7 } }), false],
    ['another organization', acme => membership(acme, { organization: { id: 7 } }), false],
    ['404', () => ({ status: 404 }), false],
    ['401', () => ({ status: 401 }), null],
    ['403', () => ({ status: 403 }), null],
    ['429', () => ({ status: 429 }), null],
    ['502', () => ({ status: 502 }), null],
    ['no answer in time', () => HANG, null],
    ['a body without a person', acme => membership(acme, { user: null }), null],
    ['a body of another form', () => ({ body: 'x' }), null],
    ['another success', acme => ({ ...membership(acme), status: 202 }), null],
  ];
  for (const [name, said, member] of ANSWERS)
    it(`Scenario: Given ${name} as the answer about a membership, when it is checked, then the person ${{ true: 'is a member', false: 'is not a member', null: 'stays unanswered' }[member]}`, async () => {
      const { project, answer, acme, recorded } = await acmeProject();
      answer(MEMBERSHIP, () => said(acme));
      const { status, body } = await project.check();
      assert.equal(status, 200);
      const [record] = recorded();
      assert.deepEqual(record.p_checks, [{ githubId: ME, login: OCTOCAT.login, member }]);
      assert.deepEqual(body, {
        ...{ joined: Number(member === true), ended: Number(member === false), refused: [] },
        ...{ complete: member !== null, more: false, throttled: false },
      });
    });

  it('Scenario: Given answers about the person’s account, when it is checked, then only 404 says that they are not a member, and another account or no answer leaves them unanswered', async () => {
    for (const [said, member] of [
      [{ status: 404 }, false],
      [{ body: { id: 7, login: 'octocat' } }, null],
      [{ body: { id: ME, login: '../x' } }, null],
      [{ status: 500 }, null],
      [HANG, null],
    ]) {
      const { project, answer, recorded, github } = await acmeProject();
      answer(USER, said);
      await project.check();
      assert.deepEqual(membersIn(recorded()[0]), { [ME]: member });
      assert.equal(github.count('GET', MEMBERSHIP), 0);
    }
  });

  it('Scenario: Given the states of an installation, when the link is checked, then gone and suspended are recorded without asking about people, and an answer that is not certain says nothing about the link', async () => {
    const unknown = { p_installation: null, members: { [ME]: null }, complete: false };
    const none = change => ({ ...change, members: {}, complete: true });
    for (const [change, expected] of [
      [
        ({ acme }) => (acme.installation = null),
        none({ p_installation: { state: 'gone', login: null } }),
      ],
      [
        ({ acme }) => (acme.suspended = true),
        none({ p_installation: { state: 'suspended', login: 'acme' } }),
      ],
      [({ acme }) => (acme.id = 7), unknown],
      [({ answer }) => answer(LIST, { status: 500 }), unknown],
      [({ answer }) => answer(LIST, { status: 401 }), unknown],
      [({ answer }) => answer(LIST, HANG), unknown],
      [({ answer }) => answer(LIST, { body: {} }), unknown],
      [
        ({ acme, answer }) => {
          acme.installation = null;
          answer(ALONE, { status: 500 });
        },
        unknown,
      ],
    ]) {
      const here = await acmeProject();
      change(here);
      const { body } = await here.project.check();
      const [record] = here.recorded();
      const { p_installation: installation } = record;
      assert.deepEqual(
        { p_installation: installation, members: membersIn(record), complete: body.complete },
        expected,
      );
      assert.deepEqual(
        [record.p_link, record.p_app, here.github.count('GET', MEMBERSHIP)],
        [here.link.id, APP_ID, 0],
      );
    }
  });

  it('Scenario: Given more installations than one page holds, when links are checked, then the list is read to its end and only a missing one is asked for alone', async () => {
    const { project, github, database, recorded } = await acmeProject();
    const others = Array.from({ length: 120 }, (_, at) => github.organization({ login: `o${at}` }));
    const last = others.at(-1);
    github.member(last, OCTOCAT);
    const gone = { ...linkOf(last, OCTOCAT), installationId: 77 };
    database.links = [linkOf(last, OCTOCAT), gone];
    await project.check();
    assert.deepEqual([github.count('GET', LIST), github.count('GET', ALONE)], [2, 1]);
    const states = recorded().map(each => [each.p_link, each.p_installation.state]);
    assert.deepEqual(
      new Map(states),
      new Map([
        [database.links[0].id, 'active'],
        [gone.id, 'gone'],
      ]),
    );
  });

  it('Scenario: Given a link that another App made, when it is handed out, then nobody is asked and nothing is recorded', async () => {
    const { project, link, github, recorded } = await acmeProject();
    link.appId = APP_ID + 1;
    const { body } = await project.check();
    assert.deepEqual([body.complete, recorded(), github.count('GET', MEMBERSHIP)], [true, [], 0]);
  });

  it('Scenario: Given a company’s managed account that GitHub shows to its own organization only, when two links are checked, then being hidden from the other one ends nothing there', async () => {
    const { project, acme, link, github, database, answer, recorded } = await acmeProject();
    const beta = github.organization({ login: 'beta' });
    const other = linkOf(beta, OCTOCAT);
    database.links = [other, link];
    answer(USER, ({ by }) => (by === beta.installation ? { status: 404 } : null));
    await project.check();
    const said = Object.fromEntries(recorded().map(each => [each.p_link, membersIn(each)]));
    assert.deepEqual(said, { [other.id]: { [ME]: false }, [link.id]: { [ME]: true } });
    assert.ok(acme.installation);
  });

  it('Scenario: Given a name that changed between two answers, when the person is not found under it, then the question is asked once more with the new name', async () => {
    const rename = {
      organization: ({ acme }) => (acme.login = 'acme-new'),
      person: ({ github }) => github.people.set(ME, 'octocat-new'),
      both: here => (rename.organization(here), rename.person(here)),
    };
    for (const change of Object.values(rename)) {
      const here = await acmeProject();
      here.answer(MEMBERSHIP, () => (change(here), { status: 404 }), 1);
      const { body } = await here.project.check();
      assert.deepEqual([body.joined, body.complete], [1, true]);
      const [{ p_checks: checks, p_installation: installation }] = here.recorded();
      assert.deepEqual(
        [checks, installation.login],
        [[{ githubId: ME, login: here.github.people.get(ME), member: true }], here.acme.login],
      );
    }
  });

  it('Scenario: Given names that cannot be settled, when the person is not found, then they stay unanswered', async () => {
    let turn = 0;
    const changes = ({ github }) => github.people.set(ME, `octocat-${(turn += 1)}`);
    for (const [change, times] of [
      [here => here.answer(MEMBERSHIP, () => (changes(here), { status: 404 })), 2],
      [here => here.answer(ALONE, { status: 500 }), 1],
      [
        here =>
          here.answer(USER, () => (here.github.count('GET', USER) > 1 ? { status: 500 } : null)),
        1,
      ],
    ]) {
      const here = await acmeProject();
      here.acme.members.clear();
      change(here);
      const { body } = await here.project.check();
      assert.deepEqual(membersIn(here.recorded()[0]), { [ME]: null });
      assert.deepEqual([body.complete, here.github.count('GET', MEMBERSHIP)], [false, times]);
    }
  });

  const ALLOW_LIST = {
    status: 403,
    body: { message: 'the `acme` organization has an IP allow list enabled' },
  };
  it('Scenario: Given a GitHub organization that refuses the service, when its members are checked, then the link says so, whichever question it refused, unless the App was suspended or removed meanwhile', async () => {
    const refused = [{ state: 'active', login: 'acme', refused: true }, { [ME]: null }];
    // Without a state that was read after the refusal, as a suspended App is refused too.
    const unsure = [{ state: null, login: null, refused: true }, { [ME]: null }];
    const suspend = ({ acme }) => (acme.suspended = true);
    const uninstall = ({ acme }) => (acme.installation = null);
    const alice = Number(ALICE_GITHUB.githubId);
    const aliceToo = ({ github, acme, link, answer }) => {
      github.member(acme, ALICE_GITHUB);
      link.people.push(alice);
      answer(new RegExp(`/memberships/${ALICE_GITHUB.login}$`), ALLOW_LIST);
    };
    for (const [patterns, change, expected] of [
      [[MEMBERSHIP], null, refused],
      [[TOKENS], null, refused],
      [[TOKENS, ALONE], null, unsure],
      [[ALONE], ({ acme }) => acme.members.clear(), unsure],
      [
        [ALONE],
        aliceToo,
        [
          { state: 'active', login: 'acme' },
          { [ME]: true, [alice]: null },
        ],
      ],
      ...[{ status: 500 }, { status: 429 }, HANG].map(said => [
        [TOKENS],
        here => (suspend(here), here.answer(ALONE, said)),
        unsure,
      ]),
      ...[MEMBERSHIP, TOKENS].flatMap(pattern => [
        [[pattern], suspend, [{ state: 'suspended', login: 'acme' }, {}]],
        [[pattern], uninstall, [{ state: 'gone', login: null }, {}]],
      ]),
    ]) {
      const here = await acmeProject();
      // The list of installations is some minutes old, and there is no token yet.
      here.link.people = [];
      await here.project.check();
      here.clock.at += 3 * MINUTE;
      here.link.people = [ME];
      change?.(here);
      for (const pattern of patterns) here.answer(pattern, ALLOW_LIST);
      const asked = here.clock.now();
      await here.project.check();
      const { p_installation: installation, ...record } = here.recorded()[1];
      assert.deepEqual([installation, membersIn(record)], expected, String(patterns));
      assert.equal(Date.parse(record.p_as_of), asked);
    }
  });

  it('Scenario: Given one organization for which GitHub refuses the whole list of installations, when all links are checked, then each is asked for alone, and only that one stays unanswered', async () => {
    const { project, acme, link, github, database, answer, recorded } = await acmeProject();
    const beta = github.organization({ login: 'beta' });
    github.member(beta, OCTOCAT);
    const other = linkOf(beta, OCTOCAT);
    database.links = [link, other];
    answer(LIST, ALLOW_LIST);
    answer(new RegExp(`^/app/installations/${acme.installation}$`), ALLOW_LIST);
    const { body } = await project.check('all');
    assert.deepEqual([body.joined, body.complete, body.more], [1, false, false]);
    const said = Object.fromEntries(recorded().map(each => [each.p_link, membersIn(each)]));
    assert.deepEqual(said, { [link.id]: { [ME]: null }, [other.id]: { [ME]: true } });
    const { p_installation: installation } = recorded().find(each => each.p_link === link.id);
    assert.deepEqual(installation, { state: null, login: null, refused: true });
    assert.equal(database.argsOf('svc_github_scanned').length, 1);
  });
});

describe('Feature: what the service keeps and how much it asks', () => {
  it('Scenario: Given a check a moment ago, when the next one comes, then the list of installations and the token are used again until they are too old', async () => {
    const { project, github, clock } = await acmeProject();
    const counts = () => [github.count('GET', LIST), github.count('POST', TOKENS)];
    await project.check();
    clock.at += 4 * MINUTE;
    await project.check();
    assert.deepEqual(counts(), [1, 1]);
    clock.at += 2 * MINUTE;
    await project.check();
    assert.deepEqual(counts(), [2, 1]);
    clock.at += 50 * MINUTE;
    await project.check();
    assert.deepEqual(counts(), [3, 2]);
    const [{ body }] = github.calls.filter(({ path }) => TOKENS.test(path));
    assert.deepEqual(body, { permissions: { members: 'read' } });
  });

  it('Scenario: Given a list of installations that GitHub refuses, when one check follows the other, then the list and each installation are asked for once in five minutes, and an old refusal is recorded with its own time', async () => {
    const { project, github, acme, link, database, clock, answer, recorded } = await acmeProject();
    const beta = github.organization({ login: 'beta', suspended: true });
    database.links = [link, linkOf(beta)];
    answer(/^\/app\/installations\?|^\/app\/installations\/\d+$/, ({ path }) =>
      path.endsWith(`/${beta.installation}`) ? null : { status: 403 },
    );
    const counts = () => [github.count('GET', LIST), github.count('GET', ALONE)];
    const started = clock.now();
    await Promise.all(Array.from({ length: 10 }, () => project.check()));
    clock.at += 4 * MINUTE;
    for (let n = 0; n < 10; n += 1) await project.check();
    assert.deepEqual(counts(), [1, 2]);
    const said = recorded().map(({ p_link: id, p_installation: { state }, p_as_of: at }) =>
      JSON.stringify([id, state, Date.parse(at) - started]),
    );
    const [, other] = database.links;
    assert.equal(said.length, 40);
    assert.deepEqual(
      new Set(said),
      new Set(
        [
          [link.id, null, 0],
          [other.id, 'suspended', 0],
        ].map(each => JSON.stringify(each)),
      ),
    );
    clock.at += 2 * MINUTE;
    // Then only the link with somebody to ask about is worth a request of the App.
    github.budget = 2499;
    await project.check();
    assert.deepEqual(counts(), [2, 3]);
    assert.equal(recorded().length, 41);
    assert.ok(acme.installation);
  });

  it('Scenario: Given a kept token that GitHub no longer takes, when people are checked, then one new token is made for all of them, and a new one that is refused too is not replaced again', async () => {
    const { project, github, acme, link, recorded, answer } = await acmeProject();
    for (const person of [ALICE_GITHUB, BOB_GITHUB]) github.member(acme, person);
    link.people.push(Number(ALICE_GITHUB.githubId), Number(BOB_GITHUB.githubId));
    await project.check();
    github.revokeTokens();
    await project.check();
    assert.equal(github.count('POST', TOKENS), 2);
    assert.deepEqual(new Set(Object.values(membersIn(recorded()[1]))), new Set([true]));
    answer(USER, { status: 401 });
    await project.check();
    assert.equal(github.count('POST', TOKENS), 3);
    assert.deepEqual(new Set(Object.values(membersIn(recorded()[2]))), new Set([null]));
  });

  it('Scenario: Given a list of installations that is older than the question, when nothing newer is known, then what it says is recorded with its own time', async () => {
    const { project, acme, link, clock, recorded, answer } = await acmeProject();
    await project.check();
    const listedAt = clock.now();
    const at = record => Date.parse(record.p_as_of);
    clock.at += 3 * MINUTE;
    await project.check();
    assert.equal(
      at(recorded()[1]),
      clock.now(),
      'an answer about a person proves the installation',
    );
    link.people = [];
    await project.check();
    assert.equal(at(recorded()[2]), listedAt);
    link.people = [ME];
    answer(MEMBERSHIP, { status: 500 });
    await project.check();
    const { p_installation: installation, ...record } = recorded()[3];
    assert.deepEqual([installation, at(record)], [null, clock.now()]);
    assert.ok(acme.installation);
  });

  it('Scenario: Given a person in many organizations, when all are checked, then their login is asked for once and no more than eight requests run at once', async () => {
    const { project, github, database, recorded, answer } = await acmeProject();
    database.links = Array.from({ length: 25 }, (_, at) => {
      const org = github.organization({ login: `org-${at}` });
      github.member(org, OCTOCAT);
      return linkOf(org, OCTOCAT);
    });
    let running = 0;
    let most = 0;
    answer(/./, async () => {
      running += 1;
      most = Math.max(most, running);
      await new Promise(setImmediate);
      running -= 1;
      return null;
    });
    const { body } = await project.check('all');
    assert.deepEqual([body.joined, body.complete, recorded().length], [25, true, 25]);
    assert.deepEqual([github.count('GET', USER), most], [1, 8]);
  });

  it('Scenario: Given each way GitHub says that too much was asked, when the next check comes, then that credential is not used before the time given, at least a minute', async () => {
    const seconds = clock => Math.ceil(clock.now() / 1000);
    for (const [said, minutes] of [
      [() => ({ status: 403, headers: { 'retry-after': '180' } }), 3],
      [() => ({ status: 429, headers: { 'retry-after': '1' } }), 1],
      [() => ({ status: 429 }), 1],
      [() => ({ status: 403, body: { message: 'You have exceeded a secondary rate limit.' } }), 1],
      [
        clock => ({
          ...{ status: 403 },
          headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': `${seconds(clock) + 600}` },
        }),
        10,
      ],
    ]) {
      const { project, answer, clock, github, recorded } = await acmeProject();
      answer(MEMBERSHIP, () => said(clock), 1);
      assert.equal((await project.check()).body.complete, false);
      assert.equal(recorded()[0].p_installation?.refused, undefined);
      const before = github.count('GET', USER);
      clock.at += minutes * MINUTE - 1000;
      assert.equal((await project.check()).body.complete, false);
      assert.equal(github.count('GET', USER), before);
      assert.equal(recorded().flatMap(each => each.p_checks).length, 1, 'nothing was asked');
      clock.at += 2000;
      assert.equal((await project.check()).body.complete, true);
    }
  });

  it('Scenario: Given an App or an organization with less than half of its requests left, when links are checked, then members are asked about, the caller included, and who may join is not, and connecting says the same of every name', async () => {
    for (const [isLow, refused] of [
      [({ by }) => by === 'app', [503, 'unavailable']],
      [({ by }) => by !== 'app', [403, 'forbidden']],
    ]) {
      const { project, github, acme, link, database, recorded } = await acmeProject();
      const alice = Number(ALICE_GITHUB.githubId);
      github.member(acme, ALICE_GITHUB, { role: 'admin' });
      link.people.push(alice);
      const beta = github.organization({ login: 'beta' });
      github.member(beta, OCTOCAT);
      const other = linkOf(beta, OCTOCAT);
      database.links = [link, other];
      github.budget = call => (isLow(call) ? 2499 : 5000);
      await project.check();
      assert.equal(recorded().length, 2);
      other.join = true;
      const { body } = await project.check('all');
      const said = recorded().slice(2);
      assert.deepEqual(
        said.map(each => [each.p_link, membersIn(each)]),
        [[link.id, { [ME]: true, [alice]: true }]],
      );
      assert.equal(body.complete, false);
      for (const githubOrganization of ['acme', 'nobody']) {
        const connect = { action: 'connect', organization: ORG, githubOrganization };
        const answer = await project.ask(connect, { person: ALICE_GITHUB });
        assert.deepEqual(codeOf(answer), refused, githubOrganization);
      }
    }
  });

  it('Scenario: Given 25 links that someone may join and is a member of none, when all are checked, then no installation is read again for them, nobody is recorded, and the check is complete', async () => {
    const { project, github, database, recorded } = await acmeProject();
    database.links = Array.from({ length: 25 }, (_, at) => ({
      ...linkOf(github.organization({ login: `org-${at}` }), OCTOCAT),
      join: true,
    }));
    const { body } = await project.check('all');
    assert.deepEqual([body.joined, body.ended, body.complete], [0, 0, true]);
    assert.deepEqual([github.count('GET', MEMBERSHIP), github.count('GET', ALONE)], [25, 0]);
    assert.deepEqual(
      recorded().flatMap(each => each.p_checks),
      [],
    );
  });

  it('Scenario: Given many calls at the same moment, when nothing is kept yet, then they share one list of installations, one token and one answer about the App', async () => {
    const { project, github } = await acmeProject();
    const many = work => Promise.all(Array.from({ length: 20 }, work));
    const checks = await many(() => project.check());
    assert.ok(checks.every(({ body }) => body.joined === 1 && body.complete));
    assert.deepEqual([github.count('GET', LIST), github.count('POST', TOKENS)], [1, 1]);
    const said = await many(() => project.ask({ action: 'status' }));
    assert.ok(said.every(({ body }) => body.ready));
    assert.equal(github.count('GET', /^\/app$/), 1);
  });

  it('Scenario: Given a call that waits for the list another one asked for, when that one runs out of time, then neither counts its links as asked about', async () => {
    const { project, clock, answer, recorded, database, github } = await acmeProject();
    // The first call has little time left when it asks for the list; the second has just begun.
    const slow = [5000, 0];
    database.rpc.threatlint_github_caller = () => {
      clock.at += slow.shift();
      return { githubId: ME };
    };
    let second;
    answer(
      LIST,
      async () => {
        second = project.check('all');
        while (database.argsOf('svc_github_candidates').length < 2) await new Promise(setImmediate);
        await new Promise(setImmediate);
        return HANG;
      },
      1,
    );
    for (const { body } of [await project.check('all'), await second])
      assert.deepEqual([body.complete, body.more], [false, true]);
    assert.equal(github.count('GET', LIST), 1);
    assert.deepEqual([recorded(), database.argsOf('svc_github_scanned')], [[], []]);
  });

  it('Scenario: Given a GitHub that does not answer, when a check runs, then it ends within twelve seconds, and what it cut short itself leaves no mark', async () => {
    const { project, clock, answer, recorded, database } = await acmeProject();
    const started = clock.now();
    answer(USER, () => {
      clock.at += 4000;
      return null;
    });
    answer(MEMBERSHIP, HANG);
    const { body } = await project.check('all');
    assert.ok(clock.now() - started <= 12_000);
    assert.deepEqual([body.complete, body.more, recorded()[0].p_checks], [false, true, []]);
    assert.deepEqual(database.argsOf('svc_github_scanned'), []);
  });
});

describe('Feature: a check of all links', () => {
  /** candidates answers these batches one after the other. */
  const hand = ({ database, clock }, ...batches) => {
    const left = [...batches];
    database.rpc.threatlint_svc_github_candidates = () => ({
      ...{ asOf: new Date(clock.now()).toISOString(), throttled: false, more: false, links: [] },
      ...left.shift(),
    });
  };

  it('Scenario: Given more links than one batch, when all are checked, then the pass goes on while there is time, and each batch that was asked moves it on', async () => {
    const here = await acmeProject();
    const { link, database, clock, project } = here;
    const [one, two, three, four, five] = Array.from({ length: 5 }, () => crypto.randomUUID());
    hand(
      here,
      ...[one, two, three, four, five].map(position => ({
        ...{ position, more: position !== five, links: [link] },
      })),
    );
    const { body } = await project.check('all');
    assert.deepEqual([body.joined, body.complete, body.more], [4, true, true]);
    assert.deepEqual(
      database.argsOf('svc_github_scanned'),
      [one, two, three, four].map(position => ({
        ...{ p_actor: ME, p_position: position, p_done: false },
      })),
    );
    assert.ok(clock.waited.every(ms => ms > 2000));
    hand(here, { position: five, more: false, links: [link] });
    assert.equal((await project.check('all')).body.more, false);
    assert.equal(database.argsOf('svc_github_scanned').at(-1).p_done, true);
  });

  it('Scenario: Given a look that comes too early, or one at the caller’s own links, when it is checked, then the links handed out are asked about and no pass moves on', async () => {
    for (const [scope, throttled] of [
      ['all', true],
      ['mine', false],
    ]) {
      const here = await acmeProject();
      hand(here, { throttled, more: throttled, links: [here.link] });
      const { body } = await here.project.check(scope);
      assert.deepEqual([body.joined, body.complete, body.throttled], [1, true, throttled]);
      const { database } = here;
      assert.deepEqual(database.argsOf('svc_github_candidates'), [{ p_actor: ME, p_scope: scope }]);
      assert.deepEqual(database.argsOf('svc_github_scanned'), []);
    }
  });

  it('Scenario: Given an App that may not ask for now, when all are checked, then the batch is not counted as asked', async () => {
    const { project, answer, database } = await acmeProject();
    answer(LIST, { status: 429 }, 1);
    for (const asked of [1, 1]) {
      const { body } = await project.check('all');
      assert.deepEqual([body.complete, body.more], [false, true]);
      assert.equal(database.argsOf('svc_github_record').length, asked);
    }
    assert.deepEqual(database.argsOf('svc_github_scanned'), []);
  });

  it('Scenario: Given one link that cannot be recorded or is busy, when several are checked, then the others are recorded and the check is not complete', async () => {
    for (const said of [
      refusal(500, '57014', 'canceling statement due to statement timeout'),
      { joined: [], ended: [], refused: [], busy: true },
    ]) {
      const { project, github, link, database } = await acmeProject();
      const beta = github.organization({ login: 'beta' });
      github.member(beta, OCTOCAT);
      const other = linkOf(beta, OCTOCAT);
      database.links = [link, other];
      database.rpc.threatlint_svc_github_record = ({ p_link: id }) =>
        id === link.id ? said : { joined: [ME], ended: [], refused: [] };
      const { body } = await project.check('all');
      assert.deepEqual([body.joined, body.complete], [1, false]);
    }
  });

  it('Scenario: Given what the database did for several people, when the check answers, then it tells the caller about themselves only', async () => {
    const { project, database } = await acmeProject();
    const alice = Number(ALICE_GITHUB.githubId);
    const carol = Number(CAROL_GITHUB.githubId);
    database.rpc.threatlint_svc_github_record = () => ({
      ...{ joined: [alice], ended: [alice, ME] },
      refused: [
        { githubId: ME, reason: 'invited' },
        { githubId: ME, reason: 'something else' },
        { githubId: carol, reason: 'full' },
      ],
    });
    const { body } = await project.check();
    assert.deepEqual([body.joined, body.ended, body.refused], [0, 1, ['invited']]);
  });

  it('Scenario: Given a database that does not hand out links, when a check runs, then it is unavailable and does not say why', async () => {
    for (const said of [
      refusal(401, '', 'Invalid API key'),
      refusal(403, '42501', 'forbidden: not the service'),
      { links: [{ id: '../x' }] },
      HANG,
    ]) {
      const { project, database, github } = await acmeProject();
      database.rpc.threatlint_svc_github_candidates = () => said;
      const answer = await project.check();
      assert.deepEqual(answer.body.message, 'unavailable: the database did not answer');
      assert.deepEqual([answer.status, github.calls.length], [503, 0]);
    }
  });
});

describe('Feature: connecting a GitHub organization', () => {
  const connect = (project, change) =>
    project.ask({ action: 'connect', organization: ORG, githubOrganization: 'acme', ...change });
  async function ownedProject() {
    const here = await acmeProject();
    here.github.member(here.acme, OCTOCAT, { role: 'admin' });
    return here;
  }

  it('Scenario: Given an owner, when they connect their organization, then the database gets GitHub’s own name and numbers for it, and administrator unless another role was chosen', async () => {
    const { project, database, acme } = await ownedProject();
    const { status, body } = await connect(project, { githubOrganization: 'ACME' });
    assert.deepEqual([status, body.link.githubOrganization], [200, { id: acme.id, login: 'acme' }]);
    await connect(project, { role: 'viewer' });
    const [first, second] = database.argsOf('svc_github_connect');
    assert.deepEqual(first, {
      ...{ p_actor: ME, p_org: ORG, p_app: APP_ID, p_installation: acme.installation },
      ...{ p_github_org: acme.id, p_login: 'acme', p_role: 'administrator' },
    });
    assert.equal(second.p_role, 'viewer');
    assert.deepEqual(database.argsOf('github_caller')[0], { p_org: ORG });
  });

  it('Scenario: Given every reason why someone is not known as an owner, a GitHub that gives no usable answer included, when they connect, then all get the same refusal and nothing is recorded', async () => {
    const answers = [];
    const unusable = [
      [INSTALLED, { status: 500 }],
      [INSTALLED, { body: {} }],
      [TOKENS, { status: 500 }],
      [USER, { status: 429 }],
      [MEMBERSHIP, HANG],
      [MEMBERSHIP, { status: 401 }],
    ];
    for (const change of [
      ({ github }) => github.organizations.pop(),
      ({ acme }) => (acme.installation = null),
      ({ acme }) => (acme.suspended = true),
      ({ acme }) => (acme.permissions = {}),
      ({ acme }) => (acme.type = 'User'),
      ({ github, acme }) => github.member(acme, OCTOCAT, { role: 'member' }),
      ({ github, acme }) => github.member(acme, OCTOCAT, { role: 'admin', state: 'pending' }),
      ({ acme }) => acme.members.clear(),
      ({ github }) => github.people.clear(),
      ({ answer }) => answer(MEMBERSHIP, { status: 403 }),
      ({ answer }) => answer(TOKENS, { status: 422 }),
      ({ answer }) =>
        answer(MEMBERSHIP, {
          body: { state: 'active', role: 'admin', user: { id: 7 }, organization: { id: 1 } },
        }),
      ({ answer, acme }) =>
        answer(INSTALLED, {
          body: { id: 5, account: { id: acme.id, login: 'other', type: 'Organization' } },
        }),
      ...unusable.map(
        ([pattern, said]) =>
          ({ answer }) =>
            answer(pattern, said),
      ),
    ]) {
      const here = await ownedProject();
      change(here);
      answers.push(await connect(here.project));
      assert.deepEqual(here.database.argsOf('svc_github_connect'), []);
    }
    assert.deepEqual(codeOf(answers[0]), [403, 'forbidden']);
    for (const answer of answers) assert.deepEqual(answer, answers[0]);
  });

  it('Scenario: Given an App that may not ask at all, for now or with this key, when someone connects, then they are told so, the same for every name', async () => {
    for (const [status, expected] of [
      [429, [503, 'unavailable']],
      [401, [503, 'not_configured']],
    ]) {
      const { project, answer } = await ownedProject();
      answer(/^\/(app|orgs\/[^/]+\/installation)$/, { status });
      await project.ask({ action: 'status' });
      for (const githubOrganization of ['acme', 'nobody'])
        assert.deepEqual(codeOf(await connect(project, { githubOrganization })), expected);
    }
  });

  it('Scenario: Given an owner whom the database refuses, when they connect, then they are told its reason, but not what it thinks of the service’s key', async () => {
    const { project, database } = await ownedProject();
    const taken =
      'conflict: this GitHub organization is connected to another Threatlint organization';
    for (const [refused, expected] of [
      [refusal(400, 'P0001', taken), [400, 'P0001', taken]],
      [
        refusal(403, '42501', 'permission denied for function threatlint_svc_github_connect'),
        [503, 'P0001', 'unavailable: the database did not answer'],
      ],
    ]) {
      database.rpc.threatlint_svc_github_connect = () => refused;
      const { status, body } = await connect(project);
      assert.deepEqual([status, body.code, body.message], expected);
    }
  });
});
