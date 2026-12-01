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
