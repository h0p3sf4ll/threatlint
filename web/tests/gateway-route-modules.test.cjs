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
  it('Scenario: Given an app when registerAccountRoutes runs then it registers the /auth routes, the vendor SDK, the sign-in pages, / and /c/:slug in order and nothing else', () => {
    const { registerAccountRoutes } = require('../lib/gateway/account-routes.cjs');
    const { app, rows } = recordingApp();
    const handler = (_req, _res, next) => next();
    registerAccountRoutes(app, { webRoot: __dirname, auth0Router: handler, admitSignIn: handler });
    assert.deepEqual(rows, [
      'GET /auth/config 1',
      'GET /auth/session 1',
      'USE /auth 1',
      'POST /auth/session 4',
      'POST /auth/anonymous 2',
      'POST /auth/logout 1',
      'GET /auth/organizations 1',
      'POST /auth/organizations 1',
      'USE /auth 1',
      'GET /vendor/auth0-spa-js.js 1',
      'GET /login 1',
      'GET /login.html 1',
      'GET /login.js 1',
      'GET /auth0-client.js 1',
      'GET /login.css 1',
      'GET /mark.svg 1',
      'GET / 1',
      'GET /c/:slug /c/:slug/ /c/:slug/login 1',
    ]);
  });
});

describe('Feature: the member routes module', () => {
  it('Scenario: Given an app when registerMemberRoutes runs then it registers the four /api/access routes in order and nothing else', () => {
    const { registerMemberRoutes } = require('../lib/gateway/member-routes.cjs');
    const { app, rows } = recordingApp();
    registerMemberRoutes(app, {});
    assert.deepEqual(rows, [
      'GET /api/access 1',
      'GET /api/access/candidates 1',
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
