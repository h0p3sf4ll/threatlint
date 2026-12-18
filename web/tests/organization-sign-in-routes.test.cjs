'use strict';

/**
 * Feature: the desktop Workbench's organization sign-in routes (lib/routes/organization-sign-in.cjs)
 * and the organization library behind /api/library/* (lib/organization-sign-in/library.cjs), each
 * over a fake sign-in, so every answer of the gateway (or its absence) is one table row. The real
 * session, the loopback flow and the gateway double are organization-sign-in-session's and
 * desktop-compat's; nothing here starts a server.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const { HttpError } = require('../lib/http.cjs');
const { registerOrganizationSignInRoutes } = require('../lib/routes/organization-sign-in.cjs');
const { GatewayError } = require('../lib/organization-sign-in/gateway-client.cjs');
const {
  createOrganizationLibrary,
  OFFLINE_NOTICE,
  OFFLINE_ELSEWHERE,
} = require('../lib/organization-sign-in/library.cjs');
const { CONTENT_TYPES } = require('../lib/data/library-model.cjs');

const STATUS = Object.freeze({ configured: true, state: 'signed_in' });
const gatewayError = (kind, code = '', status = 0) =>
  new GatewayError(kind, code, `the gateway answered ${kind}`, { status });

/** The routes over signIn: call(method, path, body) answers { status, body, next }. */
function routes(signIn, options = {}) {
  const handlers = [];
  const add = method => (route, handler) => handlers.push({ method, route, handler });
  const logs = [];
  const app = { get: add('GET'), post: add('POST'), use: add('USE') };
  registerOrganizationSignInRoutes(app, { signIn, log: message => logs.push(message), ...options });
  async function call(method, url, body) {
    const path = url.split('?')[0];
    const found = handlers.find(
      entry =>
        (entry.method === method && entry.route === path) ||
        (entry.method === 'USE' && (path === entry.route || path.startsWith(`${entry.route}/`))),
    );
    assert.ok(found, `${method} ${url} is routed`);
    const answer = { next: false };
    const res = {
      headersSent: false,
      status(code) {
        answer.status = code;
        return this;
      },
      json(payload) {
        answer.body = payload;
        this.headersSent = true;
        return this;
      },
      end() {
        this.headersSent = true;
      },
    };
    await found.handler({ method, originalUrl: url, body }, res, () => {
      answer.next = true;
    });
    return answer;
  }
  return { call, logs };
}

describe('Feature: the organization sign-in routes answer the status or a refusal the page can show', () => {
  it('Scenario: Given no desktop sign-in (npm start, a worker, a refused gateway setting) when a route is asked then the status is off and every step is 409, and /api/access answers locally', async () => {
    const configError = 'Check the Threatlint gateway URL: it must start with https://.';
    for (const [name, options, off] of [
      ['not built', {}, { configured: false, state: 'off' }],
      ['refused setting', { configError }, { configured: false, state: 'off', configError }],
    ]) {
      const { call } = routes(null, options);
      assert.deepEqual(await call('GET', '/api/organization-sign-in'), {
        next: false,
        status: 200,
        body: off,
      });
      for (const [method, path] of [
        ['POST', '/api/organization-sign-in/start'],
        ['GET', '/api/organization-sign-in/organizations'],
        ['POST', '/api/organization-sign-in/organization'],
        ['POST', '/api/organization-sign-in/cancel'],
        ['POST', '/api/organization-sign-in/sign-out'],
      ]) {
        const refused = await call(method, path, {});
        assert.deepEqual(
          [refused.status, refused.body.code],
          [409, 'organization_sign_in_off'],
          `${name}: ${method} ${path}`,
        );
      }
      assert.equal((await call('GET', '/api/access')).next, true, name);
    }
  });

  it('Scenario: Given a step that fails when it is asked then a Workbench refusal keeps its status, a gateway refusal its text, and anything else is 503 without the reason', async () => {
    for (const [failure, status, code, error] of [
      [
        Object.assign(new HttpError('Choose one of your organizations.', 400), {
          code: 'organization',
        }),
        400,
        'organization',
        'Choose one of your organizations.',
      ],
      [
        gatewayError('unauthorized', 'signed_out'),
        409,
        'not_signed_in',
        'Sign in to Threatlint first.',
      ],
      [gatewayError('rate_limited', 'backoff'), 429, 'rate_limited', /wait a minute/],
      [gatewayError('forbidden', 'desktop_route', 403), 403, 'desktop_route', /forbidden/],
      [gatewayError('not_found', '', 404), 404, 'not_found', /not_found/],
      [gatewayError('refused', 'invalid', 422), 422, 'invalid', /refused/],
      [gatewayError('unavailable', 'timeout'), 503, 'gateway_unavailable', /could not be reached/],
      [
        new Error('ECONNRESET with a secret detail'),
        503,
        'gateway_unavailable',
        /could not be reached/,
      ],
    ]) {
      const { call, logs } = routes({
        status: () => STATUS,
        organizations: () => Promise.reject(failure),
      });
      const answer = await call('GET', '/api/organization-sign-in/organizations');
      assert.equal(answer.status, status, failure.message);
      assert.equal(answer.body.code, code, failure.message);
      if (typeof error === 'string') assert.equal(answer.body.error, error);
      else assert.match(answer.body.error, error);
      assert.equal(JSON.stringify(answer.body).includes('secret detail'), false);
      assert.equal(logs.join('\n').includes('secret detail'), false);
    }
  });

  it('Scenario: Given an organization session when /api/access is asked with each method then the gateway answers it with the query and the body, and without one the local route does', async () => {
    const sent = [];
    let active = true;
    const { call } = routes({
      active: () => active,
      request: async (path, options) => {
        sent.push({ path, ...options });
        return { from: 'gateway' };
      },
    });
    for (const [method, path, body, json] of [
      ['GET', '/api/access?page=2', { ignored: true }, undefined],
      [
        'POST',
        '/api/access/invitations',
        { email: 'bob@example.test' },
        { email: 'bob@example.test' },
      ],
      ['PUT', '/api/access/members/a', { role: 'viewer' }, { role: 'viewer' }],
      ['PATCH', '/api/access/members/a', { role: 'analyst' }, { role: 'analyst' }],
      ['DELETE', '/api/access/members/a', { ignored: true }, undefined],
    ]) {
      const answer = await call(method, path, body);
      assert.deepEqual([answer.status, answer.body], [200, { from: 'gateway' }], method);
      const [pathname, search] = path.split('?');
      assert.deepEqual(
        sent.at(-1),
        {
          path: pathname,
          method,
          query: Object.fromEntries(new URLSearchParams(search)),
          json,
        },
        method,
      );
    }
    assert.equal((await call('HEAD', '/api/access')).next, true, 'HEAD stays local');
    active = false;
    assert.equal((await call('GET', '/api/access')).next, true, 'signed out stays local');
    assert.equal(sent.length, 5);
  });
});

describe('Feature: the organization library reads the gateway, and this computer when it cannot', () => {
  /** A library over a fake local library (one report, r1) and a sign-in answering `gateway`. */
  function library({ active = true, gateway, download } = {}) {
    const asked = [];
    const local = {
      list: async () => ({ reports: [{ id: 'r1' }], from: 'local' }),
      findings: async () => ({ findings: [], from: 'local' }),
      facets: async () => ({ facets: {}, from: 'local' }),
      get: async id => {
        if (id !== 'r1') throw new HttpError('Report not found in the library', 404);
        return { id, from: 'local' };
      },
      file: async (id, format) => ({ path: `${id}.${format}`, from: 'local' }),
      remove: async id => ({ removed: id, from: 'local' }),
    };
    const signIn = {
      active: () => active,
      request: async (path, options = {}) => {
        asked.push(`${options.method || 'GET'} ${path}`);
        return gateway();
      },
      download: async path => {
        asked.push(`DOWNLOAD ${path}`);
        return download();
      },
    };
    return { library: createOrganizationLibrary({ local, signIn, log() {} }), asked };
  }

  it('Scenario: Given the gateway answers when the library is read then its answer is the library, and a file has the library type for its format, never the gateway header', async () => {
    const { library: online, asked } = library({
      gateway: () => ({ from: 'gateway' }),
      download: () => ({
        content: Buffer.from('%PDF'),
        contentType: 'text/html',
        filename: 'r.pdf',
      }),
    });
    assert.equal((await online.list({ mine: '1' })).from, 'gateway');
    assert.equal((await online.get('r2')).from, 'gateway');
    const file = await online.file('r2', 'pdf');
    assert.equal(file.contentType, CONTENT_TYPES.pdf);
    assert.deepEqual(asked, [
      'GET /api/library/reports',
      'GET /api/library/reports/r2',
      'DOWNLOAD /api/library/reports/r2/pdf',
    ]);
  });

  it('Scenario: Given the gateway cannot be reached, refuses, or the person is signed out when the library is read or a report deleted then each answers as documented', async () => {
    const unreachable = () => Promise.reject(gatewayError('unavailable', 'timeout'));
    for (const [name, options, step, expected] of [
      [
        'offline list',
        { gateway: unreachable },
        l => l.list({}),
        { from: 'local', notice: OFFLINE_NOTICE },
      ],
      [
        'offline report held here',
        { gateway: unreachable },
        l => l.get('r1'),
        { from: 'local', notice: OFFLINE_NOTICE },
      ],
      [
        'offline report not held here',
        { gateway: unreachable },
        l => l.get('r2'),
        { status: 503, code: 'library_unavailable', error: OFFLINE_ELSEWHERE },
      ],
      ['offline file', { download: unreachable }, l => l.file('r1', 'md'), { from: 'local' }],
      [
        'offline delete',
        { gateway: unreachable },
        l => l.remove('r1'),
        { status: 503, code: 'library_unavailable' },
      ],
      [
        'refused delete',
        { gateway: () => Promise.reject(gatewayError('forbidden', 'review', 403)) },
        l => l.remove('r1'),
        { status: 403, code: 'review' },
      ],
      [
        'report not found',
        { gateway: () => Promise.reject(gatewayError('not_found', '', 404)) },
        l => l.get('r2'),
        { status: 404 },
      ],
      [
        'signed out',
        { active: false, gateway: () => assert.fail('the gateway is not asked') },
        l => l.list({}),
        { from: 'local' },
      ],
    ]) {
      const { library: subject } = library(options);
      let answer;
      try {
        answer = await step(subject);
      } catch (error) {
        assert.ok(error instanceof HttpError, `${name}: ${error}`);
        answer = { status: error.status, code: error.code, error: error.message };
      }
      for (const [key, value] of Object.entries(expected))
        assert.deepEqual(answer[key], value, `${name}: ${key}`);
    }
  });
});
