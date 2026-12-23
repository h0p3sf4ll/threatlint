'use strict';

/**
 * Feature: which GitHub account a username belongs to (web/lib/github-lookup.cjs): the one request it
 * makes, what each answer means, and what it does not trust. GitHub is a fake fetch, or a server on
 * 127.0.0.1 where the behaviour of Node's own fetch matters; no scenario reaches the network.
 */
const assert = require('node:assert/strict');
const http = require('node:http');
const { describe, it } = require('node:test');
const { createGitHubLookup } = require('../lib/github-lookup.cjs');
const { recorder } = require('./helpers/fetch-recorder.cjs');
const { MANAGED, NOT_LOGINS } = require('./helpers/github-logins.cjs');

const OCTOCAT = Object.freeze({ id: 583231, login: 'octocat', name: 'The Octocat', type: 'User' });
const FOUND = Object.freeze({
  result: 'found',
  account: { githubId: '583231', login: 'octocat', name: 'The Octocat' },
});
const json = (body, { status = 200, headers = {} } = {}) =>
  new Response(typeof body === 'string' ? body : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });
/** find(login) with a GitHub that gives this answer. */
const asked = (answer, login = 'octocat', options = {}) =>
  createGitHubLookup({ fetchImpl: async (...args) => answer(...args), ...options }).find(login);
const resultFor = async (...args) => (await asked(...args)).result;

/** A GitHub on 127.0.0.1 for Node's own fetch. */
async function served(t, handler) {
  const server = http.createServer(handler);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.closeAllConnections();
    return new Promise(resolve => server.close(resolve));
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  return (url, init) => fetch(`${origin}${new URL(url).pathname}`, init);
}

describe('Feature: the one request', () => {
  it('Scenario: Given a username, when it is looked up, then GitHub is asked once, at a fixed address, without credentials, a body or a redirect', async () => {
    const { fetchImpl, calls } = recorder(() => json({ ...OCTOCAT, login: 'OctoCat' }));
    const lookup = createGitHubLookup({ fetchImpl });
    assert.equal(calls.length, 0, 'nothing is asked before find()');
    assert.deepEqual(await lookup.find('OctoCat'), FOUND);
    assert.equal(calls.length, 1);
    const [{ url, options }] = calls;
    assert.equal(url, 'https://api.github.com/users/octocat');
    assert.equal(options.method, 'GET');
    assert.equal(options.redirect, 'error');
    assert.equal(options.credentials, 'omit');
    assert.equal(options.body, undefined);
    assert.ok(options.signal instanceof AbortSignal);
    assert.deepEqual(options.headers, {
      Accept: 'application/vnd.github+json',
      'Accept-Encoding': 'identity',
      'User-Agent': 'Threatlint',
      'X-GitHub-Api-Version': '2022-11-28',
    });
  });

  it('Scenario: Given text that is no GitHub username, when it is looked up, then it is refused and nothing is asked', async () => {
    const { fetchImpl, calls } = recorder();
    const lookup = createGitHubLookup({ fetchImpl });
    for (const login of [...NOT_LOGINS, '', '.', '../user', 'alice@example.com', null, 7, {}])
      await assert.rejects(lookup.find(login), TypeError, JSON.stringify(login));
    assert.equal(calls.length, 0);
    assert.throws(() => createGitHubLookup({ fetchImpl: null }), TypeError);
  });

  it('Scenario: Given the username of a company-managed account, when it is looked up, then it is asked for as it is', async () => {
    const { fetchImpl, calls } = recorder(() => json({ ...OCTOCAT, login: MANAGED }));
    const { account } = await createGitHubLookup({ fetchImpl }).find(MANAGED);
    assert.equal(calls[0].url, `https://api.github.com/users/${MANAGED}`);
    assert.equal(account.login, MANAGED);
  });
});

describe('Feature: what GitHub’s answer means', () => {
  it('Scenario: Given each status, when GitHub answers it, then the result says what the administrator can do', async () => {
    for (const [status, result] of [
      [404, 'unknown'],
      [403, 'limited'],
      [429, 'limited'],
      [401, 'unreachable'],
      [500, 'unreachable'],
      [503, 'unreachable'],
      [204, 'unreachable'],
      [301, 'unreachable'],
    ])
      assert.equal(
        await resultFor(() => new Response(null, { status, headers: { location: '/user/1' } })),
        result,
        String(status),
      );
  });

  it('Scenario: Given an answer other than 200, when it has a body, then the body is given back unread', async () => {
    for (const status of [404, 403, 500]) {
      let cancelled = false;
      const body = new ReadableStream({
        cancel() {
          cancelled = true;
        },
      });
      await asked(() => new Response(body, { status }));
      assert.equal(cancelled, true, String(status));
    }
  });

  it('Scenario: Given an account that is no person, when it is looked up, then it is not_a_person, without an account', async () => {
    for (const type of ['Organization', 'Bot', 'Mannequin'])
      assert.deepEqual(await asked(() => json({ ...OCTOCAT, type })), { result: 'not_a_person' });
  });

  it('Scenario: Given an answer about another login, or without a usable number or type, when it is read, then nobody is found', async () => {
    for (const change of [
      { login: 'hubot' },
      { login: undefined },
      { id: 0 },
      { id: -1 },
      { id: 1.5 },
      { id: '583231' },
      { id: 2 ** 53 },
      { type: undefined },
    ])
      assert.deepEqual(
        await asked(() => json({ ...OCTOCAT, ...change })),
        { result: 'unreachable' },
        JSON.stringify(change),
      );
    for (const body of ['null', '[]', '"octocat"', '{', ''])
      assert.equal(await resultFor(() => json(body)), 'unreachable', body);
  });

  it('Scenario: Given a profile name with characters nobody sees, or none, when the account is found, then the name is one clean line of at most 80 characters, or null', async () => {
    const nameFor = async name => (await asked(() => json({ ...OCTOCAT, name }))).account.name;
    const rtl = String.fromCodePoint(0x202e);
    assert.equal(await nameFor(` The${rtl}\n Octocat `), 'The Octocat');
    assert.equal((await nameFor('x'.repeat(300))).length, 80);
    for (const nothing of [null, undefined, '', ' \n', rtl, 7])
      assert.equal(await nameFor(nothing), null);
  });
});

describe('Feature: an answer that is not to be trusted', () => {
  it('Scenario: Given a body past 64 KiB, declared or not, when it is read, then it is given up, and the rest is not taken', async () => {
    const large = JSON.stringify({ ...OCTOCAT, bio: 'x'.repeat(65 * 1024) });
    assert.equal(await resultFor(() => json(large)), 'unreachable');
    assert.equal(
      await resultFor(() => json(OCTOCAT, { headers: { 'content-length': '70000' } })),
      'unreachable',
    );
    let sent = 0;
    let cancelled = false;
    const endless = new ReadableStream({
      pull(controller) {
        sent++;
        controller.enqueue(new Uint8Array(16 * 1024));
      },
      cancel() {
        cancelled = true;
      },
    });
    const headers = { 'content-type': 'application/json' };
    assert.equal(await resultFor(() => new Response(endless, { headers })), 'unreachable');
    assert.equal(cancelled, true);
    assert.ok(sent < 10, `${sent} pieces were taken`);
  });

  it('Scenario: Given a page of a proxy, compressed content or bytes that are not UTF-8, when it comes with 200, then it is no answer', async () => {
    const of = (body, headers) => () => new Response(body, { headers });
    const text = JSON.stringify(OCTOCAT);
    for (const answer of [
      of(text, { 'content-type': 'text/html' }),
      of(text, { 'content-type': 'application/json', 'content-encoding': 'gzip' }),
      // Latin-1: only strict decoding refuses it, as the JSON is whole.
      of(Buffer.from(text.replace('The', 'Th\u00e9'), 'latin1'), {
        'content-type': 'application/json',
      }),
    ])
      assert.equal(await resultFor(answer), 'unreachable');
  });

  it('Scenario: Given GitHub cannot be reached, or stops answering before or in the body, when the time is over, then unreachable', async () => {
    assert.equal(
      await resultFor(() => {
        throw new TypeError('fetch failed');
      }),
      'unreachable',
    );
    const never = (url, { signal }) =>
      new Promise((resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason));
      });
    assert.equal(await resultFor(never, 'octocat', { timeoutMs: 20 }), 'unreachable');
    const stalled = () =>
      new Response(new ReadableStream({ start: c => c.enqueue(Buffer.from('{"id":')) }), {
        headers: { 'content-type': 'application/json' },
      });
    assert.equal(await resultFor(stalled, 'octocat', { timeoutMs: 20 }), 'unreachable');
  });

  it('Scenario: Given no time limit of the caller, when GitHub does not answer, then it is given up after 5 seconds', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    let signal;
    const finding = asked((url, init) => {
      ({ signal } = init);
      return new Promise((resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason));
      });
    });
    t.mock.timers.tick(4999);
    assert.equal(signal.aborted, false);
    t.mock.timers.tick(1);
    assert.equal(signal.aborted, true);
    assert.deepEqual(await finding, { result: 'unreachable' });
  });

  it('Scenario: Given Node’s own fetch, when GitHub answers, then it is read; when it redirects, then the other address is never asked', async t => {
    const paths = [];
    let redirect = false;
    const fetchImpl = await served(t, (req, res) => {
      paths.push(req.url);
      assert.equal(req.headers.authorization, undefined);
      assert.equal(req.headers.cookie, undefined);
      assert.equal(req.headers['user-agent'], 'Threatlint');
      if (redirect) return res.writeHead(302, { location: '/users/hubot' }).end();
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(OCTOCAT));
    });
    const lookup = createGitHubLookup({ fetchImpl });
    assert.deepEqual(await lookup.find('octocat'), FOUND);
    redirect = true;
    assert.deepEqual(await lookup.find('octocat'), { result: 'unreachable' });
    assert.deepEqual(paths, ['/users/octocat', '/users/octocat']);
  });
});
