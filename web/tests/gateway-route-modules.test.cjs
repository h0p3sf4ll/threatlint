'use strict';

/**
 * Specification of the gateway route modules under web/lib/gateway/: each registers its routes on the app it
 * is given, in a fixed order, and nothing else. Their behaviour over HTTP is pinned by
 * gateway-boundary-pins, web-organizations, web-rbac and web-app.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

/** An app that records (method, path, handler count) for each registration. */
function recordingApp() {
  const rows = [];
  const app = {};
  for (const method of ['use', 'get', 'post', 'put', 'patch', 'delete', 'all'])
    app[method] = (...args) => {
      const where = typeof args[0] === 'function' ? '*' : [args[0]].flat().join(' ');
      rows.push(
        `${method.toUpperCase()} ${where} ${args.filter(a => typeof a === 'function').length}`,
      );
    };
  return { app, rows };
}

describe('Feature: the account routes module', () => {
  it('Scenario: Given a gateway without AUTH0_DESKTOP_CLIENT_ID, when the desktop exchange is posted, then it answers 404 before the sign-in budget or Auth0 is reached', () => {
    const { registerAccountRoutes } = require('../lib/gateway/account-routes.cjs');
    const chains = {};
    const app = { use() {}, get() {} };
    app.post = (route, ...args) => {
      chains[route] = args;
    };
    registerAccountRoutes(app, {
      webRoot: __dirname,
      configuration: { clientId: 'client', desktopClientId: null },
      auth0Router: () => assert.fail('Auth0 is not reached'),
      admitSignIn: () => assert.fail('the sign-in budget is not spent'),
    });
    const answer = {};
    const res = {
      status(code) {
        answer.status = code;
        return this;
      },
      json(body) {
        answer.body = body;
        return this;
      },
    };
    chains['/auth/desktop/session'][0]({ headers: {} }, res, () => assert.fail('no next'));
    assert.deepEqual(answer, { status: 404, body: { error: 'Unknown account route' } });
  });

  it('Scenario: Given an app when registerAccountRoutes runs then it registers the /auth routes, the invitation acceptance, the vendor SDK, the sign-in pages with /invite, / and /c/:slug in order and nothing else', () => {
    const { registerAccountRoutes } = require('../lib/gateway/account-routes.cjs');
    const { app, rows } = recordingApp();
    const handler = (_req, _res, next) => next();
    registerAccountRoutes(app, { webRoot: __dirname, auth0Router: handler, admitSignIn: handler });
    assert.deepEqual(rows, [
      'GET /auth/config 1',
      'GET /auth/session 1',
      'USE /auth 1',
      'POST /auth/session 4',
      'POST /auth/desktop/session 5',
      'POST /auth/anonymous 2',
      'POST /auth/logout 1',
      'GET /auth/organizations 1',
      'POST /auth/organizations 1',
      'POST /auth/invitations/accept 4',
      'USE /auth 1',
      'GET /vendor/auth0-spa-js.js 1',
      'GET /login 1',
      'GET /login.html 1',
      'GET /invite 1',
      'GET /login.js 1',
      'GET /auth0-client.js 1',
      'GET /login.css 1',
      'GET /mark.svg 1',
      'GET / 1',
      'GET /c/:slug /c/:slug/ /c/:slug/login 1',
    ]);
  });
});

describe('Feature: the invitation acceptance route', () => {
  it('Scenario: Given a profile whose invitation-accept budget is spent, when it accepts, then the answer is 429 with Retry-After 900 before UserInfo is asked or the invitation is read', async () => {
    const { registerAccountRoutes } = require('../lib/gateway/account-routes.cjs');
    const handlers = {};
    const app = {};
    for (const method of ['use', 'get', 'post'])
      app[method] = (route, ...args) => {
        handlers[`${method.toUpperCase()} ${route}`] = args.at(-1);
      };
    const calls = [];
    const pass = (_req, _res, next) => next();
    registerAccountRoutes(app, {
      webRoot: __dirname,
      configuration: { clientId: 'client' },
      tenantOrigin: 'https://tenant.auth0.test',
      auth0Router: pass,
      admitSignIn: pass,
      verifiedSession: async () => ({ user: { id: 'profile-1' } }),
      auth: { identity: () => ({ issuer: 'https://tenant.auth0.test/', subject: 'github|bob' }) },
      limit: (_req, operation, actorId) => {
        calls.push(['limit', operation, actorId]);
        return false;
      },
      auth0Client: {
        getUserInfo: async () => {
          calls.push(['userinfo']);
          return {};
        },
      },
      invitations: {
        accept: async () => {
          calls.push(['accept']);
          return { status: 'accepted' };
        },
      },
      organizations: { serialize: work => work() },
    });
    const answer = {};
    const res = {
      set(name, value) {
        answer[name] = value;
        return this;
      },
      status(code) {
        answer.status = code;
        return this;
      },
      json(body) {
        answer.body = body;
        return this;
      },
    };
    await handlers['POST /auth/invitations/accept'](
      {
        headers: {},
        body: { token: 'A'.repeat(43) },
        auth0: {
          token: 'access-token',
          user: {
            iss: 'https://tenant.auth0.test/',
            sub: 'github|bob',
            azp: 'client',
            exp: 4_000_000_000,
          },
        },
      },
      res,
      error => {
        throw error;
      },
    );
    assert.deepEqual(answer, {
      'Retry-After': '900',
      status: 429,
      body: { error: 'Too many invitation requests. Try again later.' },
    });
    assert.deepEqual(calls, [['limit', 'invitation-accept', 'profile-1']]);
  });
});

describe('Feature: the member routes module', () => {
  it('Scenario: Given an app when registerMemberRoutes runs then it registers /api/access, the six invitation routes and the two member routes in order and nothing else', () => {
    const { registerMemberRoutes } = require('../lib/gateway/member-routes.cjs');
    const { app, rows } = recordingApp();
    registerMemberRoutes(app, {});
    assert.deepEqual(rows, [
      'GET /api/access 1',
      'GET /api/access/invitations 1',
      'POST /api/access/invitations 2',
      'POST /api/access/invitations/:id/resend 1',
      'DELETE /api/access/invitations/:id 1',
      'POST /api/access/invitations/:id/approve 2',
      'POST /api/access/invitations/:id/decline 2',
      'POST /api/access/members 2',
      'DELETE /api/access/members/:subject 1',
    ]);
  });
});

describe('Feature: the report library routes module', () => {
  it('Scenario: Given an app when registerLibraryRoutes runs then it registers the five GET routes, the DELETE and the /api/library catch-all in order and nothing else', () => {
    const { registerLibraryRoutes } = require('../lib/gateway/library-routes.cjs');
    const { app, rows } = recordingApp();
    registerLibraryRoutes(app, {});
    assert.deepEqual(rows, [
      'GET /api/library/reports 1',
      'GET /api/library/findings 1',
      'GET /api/library/facets 1',
      'GET /api/library/reports/:id 1',
      'GET /api/library/reports/:id/:format 1',
      'DELETE /api/library/reports/:id 1',
      'USE /api/library 1',
    ]);
  });
});
