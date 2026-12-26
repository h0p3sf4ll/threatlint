'use strict';

/**
 * Feature: Settings > Roles & access while an organization of the team library is open
 * (web/public/management-members.js). The real page scripts run in the fake DOM, and their requests go
 * to a whole Workbench (helpers/organization-workbench.cjs), so what the page sends and what the server
 * answers are the real ones; GitHub is a fake fetch. The same screen in the web app is held by
 * ui-management-flows-invariants.test.cjs, and the routes by shared-library-members.test.cjs.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { DetailEvent, plain, settle } = require('./helpers/dom.cjs');
const { organizationPage } = require('./helpers/management.cjs');
const { inAcme } = require('./helpers/organization-workbench.cjs');
const { OCTOCAT, ALICE_GITHUB } = require('./helpers/supabase-auth-stub.cjs');
const { BOB_GITHUB, CAROL_GITHUB, callName } = require('./helpers/supabase-orgs-fake.cjs');

const STATUS = '/api/shared-library';
const MEMBERS = `${STATUS}/members`;
const ACCESS = '/api/access';
const CHANGED = 'threatlint:member-changed';
const HOSTILE = '<img src=x onerror=alert(1)>';
const OFFLINE = { status: 503, body: { error: 'Offline.', code: 'x' } };

async function until(predicate, what) {
  const end = Date.now() + 5000;
  while (!predicate()) {
    if (Date.now() > end) assert.fail(`never happened: ${what}`);
    await settle();
  }
}

/** GitHub as the Workbench asks it: Carol is there, acme is an organization, and nobody else is. */
const github = {
  githubLookup: {
    fetchImpl: async url => {
      const login = url.split('/').pop();
      if (login === CAROL_GITHUB.login)
        return Response.json({
          ...{ login, id: Number(CAROL_GITHUB.githubId), name: 'Carol', type: 'User' },
        });
      if (login === 'acme') return Response.json({ login, id: 77, type: 'Organization' });
      return new Response('{}', { status: 404 });
    },
  },
};

/**
 * The octocat's Workbench with Acme open and its page on Roles & access. people(project, acme) sets who
 * else is there. instead maps a request's path to an answer that the server does not give; access is
 * one for the role that the page asks for as it starts. quiet() ends once the page has every answer it
 * asked for, and has drawn them.
 */
async function pageIn(t, role = 'administrator', { people, wait = true, access } = {}) {
  const here = await inAcme(t, role, { integrations: github });
  people?.(here.project, here.acme);
  const instead = new Map(access && [[ACCESS, access]]);
  let waiting = 0;
  const answered = async answer => {
    waiting += 1;
    try {
      return await answer;
    } finally {
      waiting -= 1;
    }
  };
  const quiet = async () => {
    await settle();
    await until(() => !waiting, 'every answer');
  };
  const api = (url, body, method) => {
    const other = instead.get(url.split('?')[0]);
    return answered(other ? other() : here.api(url, body, method));
  };
  // The page's reader of the status, as shared-library.js publishes it.
  const asked = [];
  let status = (await here.api(STATUS)).body;
  const library = {
    status: () => status,
    api: async (path, body) => {
      asked.push(path);
      const answer = await answered(here.api(path, body));
      if (answer.body?.state) status = answer.body;
      return answer.body;
    },
  };
  const page = organizationPage({
    api,
    organization: { id: here.acme.id, name: 'Acme', role },
    globals: { ThreatlintSharedLibrary: library },
  });
  const { $, document } = page;
  const changed = [];
  document.addEventListener(CHANGED, event => changed.push(plain(event.detail)));
  $('settings-access').hidden = true;
  $('settings-access').setAttribute('data-settings-panel', 'access');
  document.body.append($('settings-access'));
  page.ready();
  await (access ? settle() : quiet());
  const list = $('management-members');
  const rows = () => [...list.querySelectorAll('.management-member')];
  const row = name =>
    [...rows(), ...list.querySelectorAll('.management-invitation')].find(item =>
      item.querySelector('strong').textContent.startsWith(name),
    );
  const labels = element => [...element.querySelectorAll('button')].map(item => item.textContent);
  /** Presses a button as the keyboard does, and waits until its step has ended. */
  const press = async (element, text) => {
    const item = [...element.querySelectorAll('button')].find(b => b.textContent === text);
    const before = page.requests.length;
    item.focus();
    item.click();
    if (page.answers.confirm) await until(() => page.requests.length > before, `asked by ${text}`);
    await until(() => ![...list.querySelectorAll('button')].some(b => b.disabled), text);
    await quiet();
  };
  const form = () => list.querySelector('.management-invite-member');
  const find = async (login, as) => {
    const [field] = form().querySelectorAll('input');
    field.value = login;
    if (as) form().querySelector('select').value = as;
    await press(form(), 'Find');
    return form().querySelector('.management-member-offer');
  };
  /** Types a username and presses Find, and does not wait for the answer. */
  const typed = login => {
    const [field] = form().querySelectorAll('input');
    field.value = login;
    field.dispatchEvent(new Event('input'));
    [...form().querySelectorAll('button')].find(b => b.textContent === 'Find').click();
  };
  const sent = () =>
    page.requests
      .filter(({ url, method }) => url.startsWith(MEMBERS) && method === 'POST')
      .map(({ url, body }) => [url.slice(MEMBERS.length + 1), body]);
  const error = () => $('management-access-error').textContent;
  const note = () => $('management-members-note').textContent;
  const focused = () => document.activeElement?.dataset?.memberControl;
  Object.assign(here, page, { library, instead, asked, changed, list, rows, row, labels, press });
  Object.assign(here, { form, find, typed, sent, error, note, focused, quiet, org: here.acme.id });
  if (wait) {
    page.section('access');
    await until(() => rows().length, 'the members');
    await quiet();
  }
  return here;
}

const lines = row => [...row.querySelectorAll('span')].map(item => item.textContent);

describe('Feature: every member sees who is in the open organization', () => {
  it('Scenario: Given members, somebody who has not accepted and an invitation, when an administrator opens Roles & access, then each is shown with the role, who added them and when, and with the steps that are possible', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => {
        project.member(acme, { ...BOB_GITHUB, name: HOSTILE }, 'viewer', { addedBy: OCTOCAT });
        project.member(acme, CAROL_GITHUB, 'analyst', { accepted: false, addedBy: OCTOCAT });
      },
    });
    await p.find('nobody-yet');
    await p.press(p.form(), 'Invite @nobody-yet');
    assert.equal(p.list.querySelector('h3').textContent, 'Organization members (4)');
    const alice = p.row(ALICE_GITHUB.name);
    assert.ok(lines(alice).includes(`@${ALICE_GITHUB.login}`));
    assert.deepEqual(p.labels(alice), ['Save role', 'Remove access']);
    assert.equal(alice.querySelector('select').value, 'administrator');
    const waiting = p.row(`@${CAROL_GITHUB.login}`);
    assert.match(lines(waiting).join('|'), /Added by @octocat on .*\|Has not accepted yet\./);
    const own = p.rows().find(row => / \(you\)$/.test(row.querySelector('strong').textContent));
    assert.deepEqual(p.labels(own), ['Save role'], 'one leaves by the menu');
    const invited = p.row('@nobody-yet');
    assert.match(lines(invited)[0], /^viewer · Expires /);
    assert.match(lines(invited)[1], /^Invited by @octocat on /);
    assert.deepEqual(p.labels(invited), ['Revoke']);
    assert.equal(p.$('organization-access-received').children.length, 0);
  });

  for (const role of ['analyst', 'viewer'])
    it(`Scenario: Given a member who is ${role}, when they open Roles & access, then they see the members and roles, and nothing to change them with`, async t => {
      const p = await pageIn(t, role);
      assert.equal(p.rows().length, 2);
      assert.equal(lines(p.row(ALICE_GITHUB.name)).at(-1), 'administrator');
      assert.equal(p.list.querySelectorAll('button, select, input').length, 0);
      assert.equal(p.list.querySelector('.management-invitations'), null);
      assert.equal(
        p.note(),
        'The administrators of Acme decide who is a member and what each may do.',
      );
      assert.equal(p.error(), '');
    });

  it('Scenario: Given a page on another section, when it starts, then the project is not asked for the members; once the section opens, the page says it is loading them', async t => {
    const p = await pageIn(t, 'viewer', { wait: false });
    assert.equal(
      p.requests.some(({ url }) => url.startsWith(MEMBERS)),
      false,
    );
    p.section('access');
    await until(() => p.list.textContent === 'Loading members…', 'the loading line');
    await until(() => p.rows().length === 2, 'the members');
  });

  it('Scenario: Given the library cannot be reached, when the section opens, then the reason and Try again are shown; and a list that is there stays when a later read fails', async t => {
    const p = await pageIn(t, 'administrator', { wait: false });
    const offline = () => OFFLINE;
    p.instead.set(MEMBERS, offline);
    p.section('access');
    await until(() => p.error() === 'Offline.', 'the reason');
    assert.deepEqual(p.labels(p.list), ['Try again']);
    p.instead.clear();
    await p.press(p.list, 'Try again');
    await until(() => p.rows().length === 2, 'the members');
    await until(() => !p.error(), 'no reason any more');
    p.instead.set(MEMBERS, offline);
    p.section('access');
    await until(() => p.error() === 'Offline.', 'the reason again');
    assert.equal(p.rows().length, 2);
  });

  it('Scenario: Given Acme is suspended, when its members are shown, then the page says so and an administrator can still remove someone', async t => {
    const p = await pageIn(t, 'administrator', {
      wait: false,
      people: (project, acme) => {
        project.member(acme, BOB_GITHUB, 'analyst');
        project.suspend(acme);
      },
    });
    await p.library.api(`${STATUS}/organizations/refresh`, { now: true });
    p.section('access');
    await until(() => p.rows().length === 3, 'the members');
    assert.match(p.note(), /^Acme is suspended by the library owner\. Nothing new can be started/);
    await p.press(p.row(BOB_GITHUB.name), 'Remove access');
    assert.equal(p.rows().length, 2);
  });
});

describe('Feature: an administrator changes who is in the open organization', () => {
  for (const [step, act] of [
    ['removed', (p, name) => p.press(p.row(name), 'Remove access')],
    [
      'made a viewer',
      (p, name) => {
        p.row(name).querySelector('select').value = 'viewer';
        return p.press(p.row(name), 'Save role');
      },
    ],
  ])
    it(`Scenario: Given a member whose computer received the Jira token, and one whose did not, when each is ${step}, then the page lists the token for the first and nothing for the second`, async t => {
      const bob = { ...BOB_GITHUB, name: 'Bob' };
      const carol = { ...CAROL_GITHUB, name: 'Carol' };
      const p = await pageIn(t, 'administrator', {
        people: (project, acme) => {
          for (const person of [bob, carol]) project.member(acme, person, 'analyst');
        },
      });
      const { id } = await p.aliceSaves({}, { token: p.sealed });
      await p.uses(bob, id);
      const received = p.$('organization-access-received');
      await act(p, 'Bob');
      await until(() => !received.hidden, 'what the computer received');
      assert.match(
        received.textContent,
        new RegExp(
          `^The computer of @${BOB_GITHUB.login} received these tokens\\..*Jira: API token`,
        ),
      );
      await act(p, 'Carol');
      await until(() => received.hidden, 'the list to go');
    });

  it('Scenario: Given a member who was made a viewer by mistake, when somebody else’s role changes and then they get theirs back, then the page asks to replace their tokens until they have it back', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => {
        project.member(acme, { ...BOB_GITHUB, name: 'Bob' }, 'analyst');
        project.member(acme, { ...CAROL_GITHUB, name: 'Carol' }, 'analyst');
      },
    });
    const { id } = await p.aliceSaves({}, { token: p.sealed });
    await p.uses(BOB_GITHUB, id);
    const received = p.$('organization-access-received');
    const becomes = async (name, role) => {
      p.row(name).querySelector('select').value = role;
      await p.press(p.row(name), 'Save role');
    };
    await becomes('Bob', 'viewer');
    await until(() => !received.hidden, 'the tokens of Bob');
    await becomes('Carol', 'administrator');
    assert.match(received.textContent, new RegExp(`^The computer of @${BOB_GITHUB.login} `));
    // A library that cannot list the tokens has nothing to say of a member who may use them.
    p.stub.failures[callName('threatlint_received_secrets')] = () => ({
      ...{ status: 404, body: { code: 'PGRST202', message: 'No function' } },
    });
    await becomes('Bob', 'analyst');
    await until(() => received.hidden, 'nothing about Bob any more');
  });

  it('Scenario: Given a library that cannot list what a computer received, when a member is removed, then the page says that, and not that there is nothing to replace', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, { ...BOB_GITHUB, name: 'Bob' }, 'analyst'),
    });
    p.stub.failures[callName('threatlint_received_secrets')] = () => ({
      ...{ status: 404, body: { code: 'PGRST202', message: 'No function' } },
    });
    const received = p.$('organization-access-received');
    await p.press(p.row('Bob'), 'Remove access');
    await until(() => !received.hidden, 'what is said about the tokens');
    assert.match(received.textContent, /^This library cannot list the tokens/);
    p.section('integrations');
    await until(() => !p.$('organization-received').hidden, 'the same in Integrations');
    assert.equal(p.$('organization-received-unknown').textContent, received.textContent);
    assert.equal(p.$('organization-received-about').hidden, true);
  });

  it('Scenario: Given a username, when it is found on GitHub, then the account is shown first and added only when the administrator says so, with the role that is chosen', async t => {
    const p = await pageIn(t);
    const offer = await p.find(`@${CAROL_GITHUB.login}`, 'analyst');
    assert.match(
      offer.textContent,
      /^Found @carol-beta \(Carol\), GitHub account 1000003\. Add this account to Acme\?/,
    );
    assert.equal(p.rows().length, 2, 'nobody is added yet');
    assert.equal(p.focused(), 'add send', 'a second Enter adds nobody');
    await p.press(offer, 'Add @carol-beta');
    assert.deepEqual(plain(p.sent().at(-1)), [
      'add',
      { organization: p.org, login: 'carol-beta', githubId: '1000003', role: 'analyst' },
    ]);
    assert.ok(p.row('@carol-beta'));
    assert.equal(offer.children.length, 0);
    assert.equal(p.form().querySelector('input').value, '');
    assert.equal(p.focused(), 'add field');
    assert.deepEqual(p.toasts, ['Added @carol-beta. They join when they accept in Threatlint.']);
  });

  it('Scenario: Given a username GitHub does not show, when it is invited and the invitation revoked, then both are sent and the list follows; an organization is never offered', async t => {
    const p = await pageIn(t);
    const none = await p.find('acme');
    assert.equal(none.textContent, '@acme is not a person on GitHub, so it cannot be added.');
    assert.deepEqual(p.labels(none), []);
    const offer = await p.find('mona-cat_octo');
    assert.match(offer.textContent, /^GitHub shows no account @mona-cat_octo\./);
    await p.press(offer, 'Invite @mona-cat_octo');
    p.answers.confirm = false;
    await p.press(p.row('@mona-cat_octo'), 'Revoke');
    assert.equal(p.sent().at(-1)[0], 'invite', 'nothing is sent without a yes');
    p.answers.confirm = true;
    await p.press(p.row('@mona-cat_octo'), 'Revoke');
    assert.equal(p.sent().at(-1)[0], 'revoke');
    assert.equal(p.row('@mona-cat_octo'), undefined);
    assert.match(p.list.textContent, /No pending invitations\./);
    assert.equal(p.focused(), 'title', 'the button is gone');
  });

  it('Scenario: Given a username that cannot be one, when Find is pressed, then the reason is shown, what was typed stays, and the list is not read again', async t => {
    const p = await pageIn(t);
    const before = p.requests.length;
    await p.find('alice@example.com');
    assert.match(p.error(), /^Use a GitHub username here\./);
    assert.equal(p.form().querySelector('input').value, 'alice@example.com');
    assert.equal(p.requests.length, before + 1);
  });

  for (const [what, path, late] of [
    ['the page still starts', null],
    ['the role is being read', ACCESS],
    ['the members are being read', MEMBERS],
    ['the members are being read, and cannot be', MEMBERS, OFFLINE],
  ])
    it(`Scenario: Given ${what}, when Find refuses what was typed, then the reason stays when the late answer comes, and goes when the section is opened again`, async t => {
      const held = Promise.withResolvers();
      const p = await pageIn(
        t,
        'administrator',
        path ? {} : { wait: false, access: () => held.promise },
      );
      const answer = late || (await p.api(`${path || ACCESS}?organization=${p.org}`));
      if (path) p.instead.set(path, () => held.promise);
      else p.instead.clear();
      const before = p.requests.length;
      p.section('access');
      const read = () =>
        p.requests.slice(before).some(({ url }) => url.startsWith(path || MEMBERS));
      await until(() => read() && p.rows().length, 'the load');
      p.typed('alice@example.com');
      await until(() => p.error(), 'the reason');
      held.resolve(answer);
      await p.quiet();
      assert.match(p.error(), /^Use a GitHub username here\./);
      p.instead.clear();
      p.section('access');
      await p.quiet();
      assert.equal(p.error(), '');
    });

  it('Scenario: Given a member, when the role is saved and the member removed, then each is sent, the keyboard stays, and each is announced for what their computer had received', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, BOB_GITHUB, 'analyst'),
    });
    const member = { githubId: BOB_GITHUB.githubId };
    const announced = role => ({
      organization: p.org,
      member: { ...member, login: BOB_GITHUB.login, role },
    });
    p.row('Bob').querySelector('select').value = 'viewer';
    await p.press(p.row('Bob'), 'Save role');
    assert.deepEqual(plain(p.sent().at(-1)), [
      'role',
      { organization: p.org, member, role: 'viewer' },
    ]);
    assert.equal(p.row('Bob').querySelector('select').value, 'viewer');
    assert.equal(p.focused(), `${BOB_GITHUB.githubId} Save role`);
    assert.deepEqual(p.changed, [announced('viewer')]);
    await p.press(p.row('Bob'), 'Remove access');
    assert.deepEqual(p.confirmed, [
      'Remove Bob from Acme? They will lose access to this organization.',
    ]);
    assert.equal(p.row('Bob'), undefined);
    assert.deepEqual(p.changed, [announced('viewer'), announced(null)]);
    assert.deepEqual(p.toasts, ['Member role updated.', 'Organization access removed.']);
  });

  for (const [what, login, after, announced] of [
    ['the person is not in the list any more', 'Bob', members => members.slice(0, 1), true],
    ['the person is still in the list', 'Bob', members => members, false],
    [
      'the person who waited is not in the list any more',
      '@carol-beta',
      members => members.slice(0, 1),
      true,
    ],
    ['the person who waits is still in the list', '@carol-beta', members => members, false],
    [
      'the person who waited has just accepted',
      '@carol-beta',
      members => members.map(item => ({ ...item, accepted: true, githubId: item.githubId || '9' })),
      false,
    ],
  ])
    it(`Scenario: Given a removal of ${login}, when the server answers with a notice and ${what}, then the notice is shown and the removal is ${announced ? '' : 'not '}announced`, async t => {
      const p = await pageIn(t, 'administrator', {
        people: (project, acme) => {
          project.member(acme, BOB_GITHUB, 'analyst');
          project.member(acme, CAROL_GITHUB, 'analyst', { accepted: false, addedBy: OCTOCAT });
        },
      });
      const { body } = await p.api(`${MEMBERS}?organization=${p.org}`);
      const answer = { ...body, members: after(body.members), notice: 'Check the list.' };
      p.instead.set(`${MEMBERS}/remove`, () => ({ status: 200, body: answer }));
      await p.press(p.row(login), 'Remove access');
      assert.match(p.list.textContent, /Check the list\./);
      assert.equal(p.changed.length, announced ? 1 : 0);
      assert.deepEqual(p.toasts, []);
    });

  it('Scenario: Given an account that is being added, when another username is typed and found meanwhile, then what was typed and its account stay', async t => {
    const p = await pageIn(t);
    const offer = await p.find(CAROL_GITHUB.login);
    const [field] = p.form().querySelectorAll('input');
    let answer;
    const waiting = new Promise(resolve => {
      answer = resolve;
    });
    const { body } = await p.api(`${MEMBERS}?organization=${p.org}`);
    p.instead.set(`${MEMBERS}/add`, () => waiting);
    offer.querySelector('button').click();
    p.typed('mona-cat_octo');
    await until(() => /@mona-cat_octo/.test(offer.textContent), 'the second look-up');
    answer({ status: 200, body });
    await until(() => p.toasts.length, 'the first one is added');
    await p.quiet();
    assert.equal(field.value, 'mona-cat_octo');
    assert.deepEqual(p.labels(offer), ['Invite @mona-cat_octo']);
  });

  it('Scenario: Given a removal that was made while the list could not be read, when it is answered, then the reason is shown and the removal is announced; one that was refused is not', async t => {
    const p = await pageIn(t);
    const said = (status, code) => () => ({ status, body: { error: `${code}.`, code } });
    p.instead.set(`${MEMBERS}/remove`, said(409, 'last_admin'));
    await p.press(p.row(ALICE_GITHUB.name), 'Remove access');
    assert.equal(p.error(), 'last_admin.');
    assert.deepEqual(p.changed, []);
    p.instead.set(`${MEMBERS}/remove`, said(503, 'list_not_read'));
    await p.press(p.row(ALICE_GITHUB.name), 'Remove access');
    assert.equal(p.error(), 'list_not_read.');
    assert.equal(p.changed.length, 1);
  });

  it('Scenario: Given the only administrator, when they change their own role, then they are asked first, the server refuses, and the list is as it was; with another administrator the page reads its status again', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, ALICE_GITHUB, 'analyst'),
    });
    const own = () => p.rows().find(row => row.textContent.includes('(you)'));
    const demote = async () => {
      own().querySelector('select').value = 'viewer';
      await p.press(own(), 'Save role');
    };
    await demote();
    assert.deepEqual(p.confirmed, [
      'Change your own role to viewer? Only another administrator can change it back.',
    ]);
    assert.match(p.error(), /^You are Acme's only administrator\./);
    assert.equal(own().querySelector('select').value, 'administrator');
    p.project.member(p.acme, ALICE_GITHUB, 'administrator');
    p.asked.length = 0;
    await demote();
    assert.equal(p.error(), '');
    assert.deepEqual(p.asked, [STATUS]);
    assert.equal(p.list.querySelectorAll('button').length, 0, 'a viewer changes nobody');
  });

  it('Scenario: Given somebody else made this person a viewer, when the list is read, then nothing is offered and the project is asked, so that the page follows', async t => {
    const p = await pageIn(t, 'administrator', {
      people: (project, acme) => project.member(acme, OCTOCAT, 'viewer'),
    });
    assert.equal(p.list.querySelectorAll('button').length, 0);
    assert.deepEqual(p.asked, [`${STATUS}/organizations/refresh`]);
  });

  it('Scenario: Given the library ended the sign-in, when a role is saved and the same person signs in again, then the refusal goes and the members are back', async t => {
    const p = await pageIn(t);
    await p.signOut();
    await p.press(p.row(ALICE_GITHUB.name), 'Save role');
    assert.deepEqual([p.rows().length, p.labels(p.list)], [0, ['Try again']]);
    assert.notEqual(p.error(), '');
    await p.signIn();
    p.document.dispatchEvent(new DetailEvent('threatlint:signed-in'));
    await until(() => p.rows().length === 2, 'the members');
    await until(() => !p.error(), 'no reason any more');
  });

  it('Scenario: Given another window opened Beta, when a member of Acme is changed here, then nothing is changed, the reason is shown, the status is read again and no list stays', async t => {
    const p = await pageIn(t);
    const beta = p.project.organization({ name: 'Beta' });
    p.project.member(beta, OCTOCAT, 'administrator');
    await p.harness.api(`${STATUS}/organizations/refresh`, { now: true });
    await p.open(beta);
    await p.press(p.row(ALICE_GITHUB.name), 'Remove access');
    assert.equal(p.error(), 'Another organization is open now. Load the page again.');
    assert.ok(p.asked.includes(STATUS));
    assert.equal(p.rows().length, 0);
    assert.deepEqual(p.changed, []);
  });
});
