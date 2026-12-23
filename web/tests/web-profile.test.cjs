'use strict';

const { describe, it, test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const bootstrap = new vm.Script(
  fs.readFileSync(path.join(__dirname, '../public/web-profile.js'), 'utf8'),
);
const response = (status, body, type = 'application/json') => ({
  status,
  ok: status >= 200 && status < 300,
  headers: { get: name => (name.toLowerCase() === 'content-type' ? type : null) },
  json: async () => body,
});
const storage = () => {
  const values = new Map();
  return {
    getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: key => values.delete(key),
  };
};
function start(
  fetchImpl,
  {
    local = storage(),
    session = storage(),
    nodes = {},
    authLogout = async () => {},
    desktop = false,
    pathname = '/',
    hash = '',
  } = {},
) {
  const events = {};
  const navigations = [];
  let reloads = 0;
  const context = vm.createContext({
    window: {
      localStorage: local,
      sessionStorage: session,
      addEventListener: () => {},
      ThreatlintAuth: { logout: authLogout },
      // true is a plain desktop bridge (a version only); an object is the bridge itself.
      ...(desktop ? { threatlintDesktop: desktop === true ? { version: '1.0' } : desktop } : {}),
    },
    document: {
      readyState: 'loading',
      addEventListener: (type, listener) => {
        events[`document:${type}`] = listener;
      },
      getElementById: id => nodes[id] || null,
      body: { classList: { add: () => {} } },
    },
    location: {
      pathname,
      hash,
      origin: 'https://app.threatlint.dev',
      href: `https://app.threatlint.dev${pathname}${hash}`,
      replace: target => navigations.push(target),
      reload: () => {
        reloads += 1;
      },
    },
    fetch: fetchImpl,
    setInterval: () => 1,
    URL,
    Headers,
    BroadcastChannel: class {
      addEventListener(type, listener) {
        events[type] = listener;
      }
      postMessage() {}
    },
  });
  bootstrap.runInContext(context);
  return {
    profile: context.window.ThreatlintProfile,
    window: context.window,
    local,
    session,
    events,
    navigations,
    get reloads() {
      return reloads;
    },
  };
}
const userResponse = id =>
  response(200, { web: true, user: { id, email: `${id}@example.test`, displayName: id } });

test('two accounts sharing a browser never read each other’s preferences or triage history', async () => {
  const local = storage(),
    session = storage();
  local.setItem('threatlint.preferences.v2', 'desktop selections');
  session.setItem('threatlint.fpreview.run.v1', 'desktop history');
  const alice = start(async () => userResponse('alice'), { local, session });
  await alice.profile.ready;
  assert.equal(alice.profile.storage.getItem('threatlint.preferences.v2'), null);
  assert.equal(alice.profile.sessionStorage.getItem('threatlint.fpreview.run.v1'), null);
  alice.profile.storage.setItem('threatlint.preferences.v2', 'Alice model');
  alice.profile.sessionStorage.setItem('threatlint.fpreview.run.v1', 'Alice findings');
  const bob = start(async () => userResponse('bob'), { local, session });
  await bob.profile.ready;
  assert.equal(bob.profile.storage.getItem('threatlint.preferences.v2'), null);
  assert.equal(bob.profile.sessionStorage.getItem('threatlint.fpreview.run.v1'), null);
  bob.profile.storage.setItem('threatlint.preferences.v2', 'Bob model');
  assert.equal(alice.profile.storage.getItem('threatlint.preferences.v2'), 'Alice model');
  assert.equal(local.getItem('threatlint.preferences.v2'), 'desktop selections');
  assert.equal(session.getItem('threatlint.fpreview.run.v1'), 'desktop history');
  const aliceReload = start(async () => userResponse('alice'), { local, session });
  await aliceReload.profile.ready;
  assert.equal(aliceReload.profile.storage.getItem('threatlint.preferences.v2'), 'Alice model');
  assert.equal(
    aliceReload.profile.sessionStorage.getItem('threatlint.fpreview.run.v1'),
    'Alice findings',
  );
});

test('identity must resolve before browser history is read or written', async () => {
  let resolve;
  const pending = new Promise(ready => {
    resolve = ready;
  });
  const client = start(() => pending);
  assert.throws(() => client.profile.storage.getItem('threatlint.preferences.v2'), /still loading/);
  assert.throws(
    () => client.profile.sessionStorage.setItem('threatlint.fpreview.run.v1', 'unsafe'),
    /still loading/,
  );
  resolve(userResponse('alice'));
  await client.profile.ready;
  assert.equal(client.profile.storage.getItem('threatlint.preferences.v2'), null);
});

test('desktop server preserves its existing browser preferences and history keys', async () => {
  const local = storage(),
    session = storage();
  local.setItem('threatlint.preferences.v2', 'desktop model');
  session.setItem('threatlint.fpreview.run.v1', 'desktop findings');
  const client = start(async () => response(200, '<html>desktop app</html>', 'text/html'), {
    local,
    session,
  });
  await client.profile.ready;
  assert.equal(client.profile.web, false);
  assert.equal(client.profile.storage.getItem('threatlint.preferences.v2'), 'desktop model');
  assert.equal(
    client.profile.sessionStorage.getItem('threatlint.fpreview.run.v1'),
    'desktop findings',
  );
  client.profile.storage.setItem('threatlint.asked', '1');
  assert.equal(local.getItem('threatlint.asked'), '1');
});

test('failed profile load does not fall back to another account’s unscoped storage', async () => {
  const client = start(async () => response(503, { error: 'unavailable' }));
  await assert.rejects(client.profile.ready, /could not be loaded/);
  assert.throws(() => client.profile.storage.getItem('threatlint.preferences.v2'), /still loading/);
});

test('expired login redirects and account changes reload stale in-memory work', async () => {
  let next = userResponse('alice');
  const client = start(async () => next);
  await client.profile.ready;
  next = userResponse('bob');
  assert.equal(await client.profile.check(), false);
  assert.equal(client.reloads, 1);
  next = response(401, { error: 'Sign in required' });
  assert.equal(await client.profile.check(), false);
  assert.deepEqual(client.navigations, ['/login']);
  client.events.message({ data: { type: 'session-changed' } });
  assert.equal(client.reloads, 2);
});

test('sign out revokes the application session before redirecting through Auth0 logout', async () => {
  const order = [];
  const nodes = Object.fromEntries(
    ['web-profile', 'web-profile-name', 'web-signout', 'web-profile-error'].map(id => [
      id,
      {
        textContent: '',
        hidden: true,
        handlers: {},
        addEventListener(type, listener) {
          this.handlers[type] = listener;
        },
      },
    ]),
  );
  const client = start(
    async (url, options) => {
      if (url === '/auth/logout') {
        assert.equal(options.method, 'POST');
        order.push('revoke-cookie');
        return response(204, null);
      }
      return userResponse('alice');
    },
    {
      nodes,
      authLogout: async () => {
        order.push('auth0-logout');
      },
    },
  );
  await client.profile.ready;
  client.events['document:DOMContentLoaded']();
  await nodes['web-signout'].handlers.click();
  assert.deepEqual(order, ['revoke-cookie', 'auth0-logout']);
  assert.deepEqual(client.navigations, []);
});

test('a provider logout failure still leaves the revoked Threatlint session and returns to explicit sign in', async () => {
  const nodes = Object.fromEntries(
    ['web-profile', 'web-profile-name', 'web-signout', 'web-profile-error'].map(id => [
      id,
      {
        textContent: '',
        handlers: {},
        addEventListener(type, listener) {
          this.handlers[type] = listener;
        },
      },
    ]),
  );
  const client = start(
    async url => (url === '/auth/logout' ? response(204, null) : userResponse('alice')),
    {
      nodes,
      authLogout: async () => {
        throw new Error('Auth0 temporarily unavailable');
      },
    },
  );
  await client.profile.ready;
  client.events['document:DOMContentLoaded']();
  await nodes['web-signout'].handlers.click();
  assert.deepEqual(client.navigations, ['/login?notice=provider-logout']);
});

test('native desktop preserves the OS-user profile and works without any authentication network request', async () => {
  const requests = [];
  const local = storage();
  local.setItem('threatlint.preferences.v2', 'individual desktop model');
  const client = start(
    async url => {
      requests.push(url);
      throw new Error('offline');
    },
    { desktop: true, local },
  );
  await client.profile.ready;
  // Only the local server's team-library status is read, and its failure keeps local mode.
  assert.deepEqual(requests, ['/api/shared-library']);
  assert.equal(client.profile.web, false);
  assert.equal(client.profile.shared, false);
  assert.equal(
    client.profile.storage.getItem('threatlint.preferences.v2'),
    'individual desktop model',
  );
  assert.equal(await client.profile.check(), true);
  assert.deepEqual(client.navigations, []);
});

test('native desktop never asks the desktop app for an account: the header shows none and nothing signs out', async () => {
  const node = () => {
    const listeners = {};
    return {
      hidden: true,
      textContent: '',
      addEventListener: (type, listener) => {
        listeners[type] = listener;
      },
      listeners,
    };
  };
  const nodes = Object.fromEntries(
    ['web-profile', 'web-profile-name', 'web-signout', 'profile-avatar'].map(id => [id, node()]),
  );
  const requests = [];
  const client = start(
    async url => {
      requests.push(url);
      return response(200, {});
    },
    {
      nodes,
      // A bridge from the build that signed in before the Workbench: its calls must never be used.
      desktop: {
        version: '1.0',
        account: async () => assert.fail('the desktop app has no account to show'),
        signOut: async () => assert.fail('the desktop app has no account to sign out'),
      },
      authLogout: async () => assert.fail('the desktop never ends a web session'),
    },
  );
  await client.profile.ready;
  assert.equal(client.profile.web, false);
  assert.equal(Object.hasOwn(client.profile, 'account'), false);
  // No header identity is shown and no listener waits for the page to show one.
  assert.equal(client.events['document:DOMContentLoaded'], undefined);
  assert.equal(nodes['web-profile'].hidden, true);
  assert.equal(nodes['web-profile-name'].textContent, '');
  assert.deepEqual(nodes['web-signout'].listeners, {});
  assert.deepEqual(requests, ['/api/shared-library']);
});

test('company session expiry keeps its company sign-in route', async () => {
  let expired = false;
  const client = start(
    async () =>
      expired
        ? response(401, {})
        : response(200, {
            web: true,
            user: {
              id: 'company-profile',
              email: 'alice@example.test',
              displayName: 'Alice',
              company: { slug: 'acme', name: 'Acme', organizationId: 'org_acme' },
            },
          }),
    { pathname: '/c/acme/' },
  );
  await client.profile.ready;
  assert.equal(client.profile.loginPath(), '/c/acme/login');
  expired = true;
  await client.profile.check();
  assert.deepEqual(client.navigations, ['/c/acme/login']);
  const initiallyExpired = start(async () => response(401, {}), { pathname: '/c/acme/' });
  await assert.rejects(initiallyExpired.profile.ready, /Sign in/);
  assert.deepEqual(initiallyExpired.navigations, ['/c/acme/login']);
});

test('profile context accompanies only protected same-origin requests and cannot leak to third-party services', async () => {
  const calls = [];
  const client = start(async (url, options) => {
    calls.push({ url, options });
    return url === '/auth/session' ? userResponse('alice') : response(200, {});
  });
  await client.profile.ready;
  await client.profile.fetch('/api/model-preferences', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', 'X-Threatlint-Profile': 'stale-id' },
    body: '{}',
  });
  await client.profile.fetch('/auth/logout', { method: 'POST' });
  await client.profile.fetch('https://thirdparty.example/api/private', {
    headers: { Authorization: 'Bearer provider-key' },
  });
  await client.profile.fetch('/auth/config');
  assert.equal(calls[1].options.headers.get('X-Threatlint-Profile'), 'alice');
  assert.equal(calls[1].options.headers.get('Content-Type'), 'application/json');
  assert.equal(calls[2].options.headers.get('X-Threatlint-Profile'), 'alice');
  assert.equal(Object.hasOwn(calls[3].options.headers, 'X-Threatlint-Profile'), false);
  assert.equal(calls[3].options.headers.Authorization, 'Bearer provider-key');
  assert.equal(calls[4].options.headers, undefined);
});

test('desktop fetch delegates without adding an authentication or profile header', async () => {
  const calls = [];
  const client = start(
    async (url, options) => {
      calls.push({ url, options });
      return response(200, {});
    },
    { desktop: true },
  );
  await client.profile.ready;
  // The one request of ready: whether the desktop is signed in to a team library.
  assert.deepEqual(
    calls.map(call => call.url),
    ['/api/shared-library'],
  );
  const options = { method: 'GET' };
  await client.profile.fetch('/api/sessions', options);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].options, options);
  assert.equal(calls[1].options.headers, undefined);
});

test('download URLs preserve export options and bind the current profile without exposing context to external sites', async () => {
  const client = start(async () => userResponse('alice'));
  await client.profile.ready;
  const bound = client.profile.url('/api/metrics/export?source=runtime#csv');
  assert.equal(bound, '/api/metrics/export?source=runtime&_profile=alice#csv');
  const duplicate = new URL(
    client.profile.url('/api/report/export?_profile=old&_profile=another&format=md'),
    'https://app.threatlint.dev',
  );
  assert.deepEqual(duplicate.searchParams.getAll('_profile'), ['alice']);
  assert.equal(duplicate.searchParams.get('format'), 'md');
  assert.equal(
    client.profile.url('https://outside.example/api/export'),
    'https://outside.example/api/export',
  );
  assert.equal(client.profile.url('/login'), '/login');
  assert.equal(
    client.profile.url('blob:https://app.threatlint.dev/file'),
    'blob:https://app.threatlint.dev/file',
  );
  const desktop = start(
    async () => {
      throw new Error('offline');
    },
    { desktop: true },
  );
  await desktop.profile.ready;
  assert.equal(
    desktop.profile.url('/api/metrics/export?source=runtime'),
    '/api/metrics/export?source=runtime',
  );
});

test('an open company tab follows canonical renamed slugs without losing its active view', async () => {
  let company = { slug: 'acme', name: 'Acme', organizationId: 'org_acme' };
  const client = start(
    async () =>
      response(200, {
        web: true,
        user: {
          id: 'same-company-profile',
          email: 'alice@example.test',
          displayName: 'Alice',
          company,
        },
      }),
    { pathname: '/c/acme/', hash: '#settings' },
  );
  await client.profile.ready;
  company = { ...company, slug: 'acme-renamed', name: 'Acme Renamed' };
  assert.equal(await client.profile.check(), false);
  assert.deepEqual(client.navigations, ['/c/acme-renamed/#settings']);
  assert.equal(client.profile.loginPath(), '/c/acme-renamed/login');
});

describe('Feature: the sign-in path names a company only by a slug of the company pattern', () => {
  async function loginPathFor(slug, pathname = '/') {
    const company = slug === undefined ? null : { slug, name: 'Acme', organizationId: 'org_acme' };
    const user = { id: 'login-path', email: 'a@example.test', displayName: 'A', company };
    const client = start(async () => response(200, { web: true, user }), { pathname });
    await client.profile.ready;
    return client.profile.loginPath();
  }

  it("Scenario: Given the profile's company slug acme, when the sign-in path is read, then it is /c/acme/login, whatever the page path", async () => {
    assert.equal(await loginPathFor('acme'), '/c/acme/login');
    assert.equal(await loginPathFor('acme', '/c/other-co/'), '/c/acme/login');
  });

  it('Scenario: Given no company in the profile, when the sign-in path is read, then a page path /c/<slug>/ of the pattern names the company and anything else gives /login', async () => {
    assert.equal(await loginPathFor(undefined, '/c/acme/'), '/c/acme/login');
    assert.equal(await loginPathFor(undefined, '/c/acme'), '/c/acme/login');
    assert.equal(await loginPathFor(undefined, '/'), '/login');
    assert.equal(await loginPathFor(undefined, '/c/-acme/'), '/login');
    assert.equal(await loginPathFor(undefined, '/c/Acme/'), '/login');
    assert.equal(await loginPathFor(undefined, '/c/a/'), '/login');
  });

  it('Scenario: Given a profile company slug outside the pattern, when the sign-in path is read, then it is ignored and the page path decides, exactly as with no company', async () => {
    assert.equal(await loginPathFor('../../evil'), '/login');
    assert.equal(await loginPathFor('a/b'), '/login');
    assert.equal(await loginPathFor('/evil.example'), '/login');
    assert.equal(await loginPathFor('Acme'), '/login');
    assert.equal(await loginPathFor('-acme', '/c/acme/'), '/c/acme/login');
    assert.equal(await loginPathFor('../../evil', '/c/acme/'), '/c/acme/login');
    assert.equal(await loginPathFor(42), '/login');
    assert.equal(await loginPathFor('', '/c/acme/'), '/c/acme/login');
  });
});

describe('Feature: a local Workbench learns at start whether it is signed in to a team library', () => {
  const ALICE = {
    id: '6f1c2d3e-0000-4000-8000-000000000001',
    name: 'Alice',
    email: 'alice@example.com',
  };
  const status = overrides => ({
    configured: true,
    project: 'abcdefghijklmnopqrst.supabase.co',
    state: 'signed_in',
    user: ALICE,
    active: true,
    bannerDismissed: false,
    ...overrides,
  });
  /** A local server: /auth/session as `session` answers it (none on the desktop), then the status. */
  function local(
    shared,
    { desktop = false, session = response(404, 'Not found', 'text/html') } = {},
  ) {
    const calls = [];
    const client = start(
      async (url, options) => {
        calls.push({ url, options });
        if (url === '/auth/session') return session;
        if (url === '/api/shared-library') {
          if (shared instanceof Error) throw shared;
          return shared;
        }
        return response(404, {});
      },
      { desktop },
    );
    return { client, calls };
  }

  for (const [where, options] of [
    ['the desktop', { desktop: true }],
    [
      'npm start in a browser (an HTML answer to /auth/session)',
      {
        session: response(200, '<!doctype html>', 'text/html'),
      },
    ],
    ['npm start in a browser (a 404 from /auth/session)', {}],
  ]) {
    it(`Scenario: Given ${where} and an active member, when the profile is ready, then it is shared, names the member and stays a local profile`, async () => {
      const { client, calls } = local(response(200, status()), options);
      await client.profile.ready;
      assert.equal(client.profile.shared, true);
      assert.equal(client.profile.web, false);
      assert.deepEqual({ ...client.profile.user }, ALICE);
      assert.equal(client.profile.sharedLibrary.project, 'abcdefghijklmnopqrst.supabase.co');
      assert.equal(calls.at(-1).url, '/api/shared-library');
      assert.equal(calls.at(-1).options.cache, 'no-store');
      // Local storage keys stay the desktop's own: a member is not a web profile.
      client.local.setItem('threatlint.preferences.v2', 'desktop model');
      assert.equal(client.profile.storage.getItem('threatlint.preferences.v2'), 'desktop model');
      assert.equal(client.profile.url('/api/report/export'), '/api/report/export');
    });
  }

  it('Scenario: Given a member who has not answered the consent question, when the profile is ready, then it is not shared yet and keeps the status for the Settings section', async () => {
    const answer = status({ active: false, consent: { needed: true, existing: 12 } });
    const { client } = local(response(200, answer), { desktop: true });
    await client.profile.ready;
    assert.equal(client.profile.shared, false);
    assert.equal(client.profile.user, null);
    assert.equal(client.profile.sharedLibrary.consent.existing, 12);
  });

  it('Scenario: Given an active answer without a usable member, when the profile is ready, then it stays local', async () => {
    for (const user of [null, { id: '', email: 'alice@example.com' }, { id: 'u1' }, 'alice']) {
      const { client } = local(response(200, status({ user })), { desktop: true });
      await client.profile.ready;
      assert.equal(client.profile.shared, false, JSON.stringify(user));
      assert.equal(client.profile.user, null);
    }
  });

  for (const [what, answer] of [
    ['signed out', response(200, status({ state: 'signed_out', user: undefined, active: false }))],
    ['not configured', response(200, { configured: false, state: 'off' })],
    ['an older server without the route', response(404, '<!doctype html>', 'text/html')],
    ['a server error', response(500, { error: 'boom' })],
    ['an HTML answer', response(200, '<!doctype html>', 'text/html')],
    ['a JSON answer that is not an object', response(200, ['signed_in'])],
    ['no network', new Error('offline')],
  ]) {
    it(`Scenario: Given ${what}, when the profile is ready, then it resolves in today's local mode`, async () => {
      const { client } = local(answer, { desktop: true });
      await client.profile.ready;
      assert.equal(client.profile.shared, false);
      assert.equal(client.profile.web, false);
      assert.equal(client.profile.user, null);
    });
  }

  describe('Rule: with a GitHub sign-in the person is kept for the header, and only a 0001 member who answered is shared', () => {
    const OCTOCAT = { githubId: '583231', login: 'octocat', name: 'The Octocat' };
    const github = overrides =>
      status({ method: 'github', schema: '0001', person: OCTOCAT, ...overrides });

    it('Scenario: Given an active 0001 member signed in with GitHub, when the profile is ready, then it is shared as the member, and the person and the whole status are kept', async () => {
      const answer = github({ welcome: false, restricted: true });
      const { client } = local(response(200, answer), { desktop: true });
      await client.profile.ready;
      assert.equal(client.profile.shared, true);
      assert.deepEqual({ ...client.profile.user }, ALICE);
      assert.deepEqual({ ...client.profile.person }, OCTOCAT);
      assert.deepEqual(client.profile.sharedLibrary, answer);
    });

    it('Scenario: Given a GitHub sign-in on a 0004 project, when the profile is ready, then it is not shared, and the person is kept for the header', async () => {
      const answer = github({ schema: '0004', membership: 'none', user: null, active: false });
      const { client } = local(response(200, answer), { desktop: true });
      await client.profile.ready;
      assert.equal(client.profile.shared, false);
      assert.equal(client.profile.user, null);
      assert.deepEqual({ ...client.profile.person }, OCTOCAT);
      assert.equal(client.profile.sharedLibrary.schema, '0004');
    });

    it('Scenario: Given a member of an open organization, whose user has a GitHub number and an empty email, when the profile is ready, then it is shared and names the organization', async () => {
      const active = { id: 'org_acme', slug: 'acme', name: 'Acme', role: 'analyst' };
      const user = { id: '583231', name: 'The Octocat', email: '' };
      const { client } = local(
        response(200, github({ schema: '0004', user, organization: { active } })),
        { desktop: true },
      );
      await client.profile.ready;
      assert.equal(client.profile.shared, true);
      assert.deepEqual({ ...client.profile.user }, user);
      assert.deepEqual({ ...client.profile.organization }, active);
    });

    it('Scenario: Given each kind of library, when work is started, then the request names the open organization or none only where there are organizations, by the status shown now', async () => {
      const acme = { id: 'org_acme', slug: 'acme', name: 'Acme', role: 'analyst' };
      const none = github({ schema: '0004', organization: { active: null } });
      for (const [status, named] of [
        [github({ schema: '0004', organization: { active: acme } }), { organization: 'org_acme' }],
        [none, { organization: 'none' }],
        [github({ schema: '0001' }), {}],
        [github({}), {}],
        [{ configured: false, state: 'off' }, {}],
      ]) {
        const { client } = local(response(200, status), { desktop: true });
        await client.profile.ready;
        assert.deepEqual({ ...client.profile.startsFor() }, named);
        // shared-library.js holds the newest one.
        client.window.ThreatlintSharedLibrary = { status: () => none };
        assert.deepEqual({ ...client.profile.startsFor() }, { organization: 'none' });
      }
    });

    it('Scenario: Given an organization that is open before its library is there, when the profile is ready, then it names the organization and is not shared', async () => {
      const active = { id: 'org_acme', slug: 'acme', name: 'Acme', role: 'analyst' };
      const answer = github({
        schema: '0004',
        user: null,
        active: false,
        organization: { active, sharing: 'later' },
      });
      const { client } = local(response(200, answer), { desktop: true });
      await client.profile.ready;
      assert.equal(client.profile.shared, false);
      assert.equal(client.profile.organization.id, 'org_acme');
    });

    it('Scenario: Given a user with no email key, or no open organization, when the profile is ready, then the one is still refused and the other names none', async () => {
      const { client } = local(
        response(200, github({ schema: '0004', user: { id: '583231', name: 'The Octocat' } })),
        { desktop: true },
      );
      await client.profile.ready;
      assert.equal(client.profile.shared, false);
      assert.equal(client.profile.user, null);
      assert.equal(client.profile.organization, null);
      const member = local(response(200, github({})), { desktop: true });
      await member.client.profile.ready;
      assert.equal(member.client.profile.organization, null, '0001 has no organization');
    });

    it('Scenario: Given GitHub mode signed out, a sign-in in progress, or an email status that carries a person, when the profile is ready, then there is no person', async () => {
      for (const answer of [
        github({ state: 'signed_out', person: null, user: null, active: false, welcome: true }),
        github({
          state: 'signing_in',
          person: null,
          user: null,
          active: false,
          signIn: { expiresAt: 1, opened: true, link: null },
        }),
        status({ person: OCTOCAT }),
        github({ person: { githubId: '0123', login: 'octocat' } }),
        github({ person: 'octocat' }),
      ]) {
        const { client } = local(response(200, answer), { desktop: true });
        await client.profile.ready;
        assert.equal(client.profile.person, null, JSON.stringify(answer.person));
      }
    });
  });

  it('Scenario: Given the web portal, when the profile is ready, then the team library is never asked about', async () => {
    const calls = [];
    const client = start(async url => {
      calls.push(url);
      return userResponse('alice');
    });
    await client.profile.ready;
    assert.deepEqual(calls, ['/auth/session']);
    assert.equal(client.profile.shared, false);
    assert.equal(client.profile.sharedLibrary, null);
  });
});
