'use strict';

// The desktop's company AWS sign-in on the page (web/public/aws-sign-in.js): the first-run banner
// and Settings › Integrations › Company AWS sign-in, in each shape of GET /api/aws/login
// (lib/aws-login.cjs). Every scenario runs the real script against the fake DOM, with the local
// server answered from a table: a view for every step that worked, and { error } with a 4xx for one
// that did not.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  createDocument,
  idsFromIndexHtml,
  loadPublicScript,
  response,
  settle,
} = require('./helpers/dom.cjs');

const IDS = idsFromIndexHtml();
const IDLE = { available: true, profile: 'appsec', managed: false, signedIn: false, state: 'idle' };
const MANAGED = { ...IDLE, managed: true, message: 'Sign in to AWS to read references.' };
const WAITING = {
  ...MANAGED,
  state: 'awaiting_sign_in',
  message: 'Approve the sign-in in your browser, then return here.',
};
const READY = { ...MANAGED, signedIn: true, state: 'ready', message: 'Signed in.' };

/** The page with aws-sign-in.js loaded; `table` answers requests by "METHOD url". */
async function page({ table = {}, web = false, organization = null } = {}) {
  const document = createDocument({ ids: IDS });
  const requests = [];
  const timers = [];
  const fetch = async (url, init = {}) => {
    const request = {
      url,
      method: init.method || 'GET',
      body: init.body === undefined ? undefined : JSON.parse(init.body),
    };
    requests.push(request);
    const reply = table[`${request.method} ${url}`];
    if (reply === undefined)
      return response({ error: `unexpected ${request.method} ${url}` }, { status: 404 });
    return typeof reply === 'function' ? reply(request) : reply;
  };
  loadPublicScript('aws-sign-in.js', {
    document,
    window: { ThreatlintProfile: { web, organization, ready: Promise.resolve(), fetch } },
    fetch: () => assert.fail('the unbound global fetch was used'),
    CustomEvent: DetailEvent,
    setTimeout: (callback, ms) => timers.push({ callback, ms }),
    clearTimeout() {},
  });
  await settle(5);
  const node = id => document.getElementById(id);
  return {
    node,
    requests,
    timers,
    asked: () => requests.map(request => `${request.method} ${request.url}`),
    click: async id => {
      node(id).click();
      await settle(5);
    },
  };
}

describe('Feature: the company AWS sign-in reads Parameter Store references with a company session', () => {
  it('Scenario: Given no company setup, when the page loads, then the banner stays hidden and the section takes a setup code', async () => {
    const f = await page({ table: { 'GET /api/aws/login': response(IDLE) } });
    assert.deepEqual(f.asked(), ['GET /api/aws/login']);
    assert.equal(f.node('aws-banner').hidden, true);
    assert.equal(f.node('aws-company').hidden, false);
    assert.equal(f.node('aws-setup').hidden, false);
    assert.equal(f.node('aws-easy').hidden, true);
  });

  it('Scenario: Given an organization open or none, when the section shows, then only under the settings of an organization has it the heading that it is this computer’s', async () => {
    for (const [organization, answer, hidden] of [
      [{ id: 'org_acme', name: 'Acme' }, IDLE, false],
      [{ id: 'org_acme', name: 'Acme' }, { available: false }, true],
      [null, IDLE, true],
    ]) {
      const table = { 'GET /api/aws/login': response(answer) };
      const f = await page({ table, organization });
      assert.equal(f.node('aws-company-title').hidden, hidden);
    }
  });

  it('Scenario: Given a setup code, when it is saved, then only the code is posted and the company sign-in is offered', async () => {
    const f = await page({
      table: {
        'GET /api/aws/login': response(IDLE),
        'POST /api/aws/setup': response(MANAGED),
      },
    });
    f.node('aws-setup-code').value = '  fixture-code  ';
    await f.click('aws-setup-save');
    assert.deepEqual(f.requests.at(-1).body, { code: 'fixture-code' });
    assert.equal(f.node('aws-setup-code').value, '');
    assert.equal(f.node('aws-easy').hidden, false);
    assert.equal(f.node('aws-setup').hidden, true);
    assert.equal(f.node('aws-banner').hidden, false);
  });

  it('Scenario: Given an invalid setup code, when it is saved, then the server error shows and the code stays', async () => {
    const f = await page({
      table: {
        'GET /api/aws/login': response(IDLE),
        'POST /api/aws/setup': response(
          { error: 'That setup code is not valid.' },
          { status: 400 },
        ),
      },
    });
    f.node('aws-setup-code').value = 'nonsense';
    await f.click('aws-setup-save');
    assert.equal(f.node('aws-error').textContent, 'That setup code is not valid.');
    assert.equal(f.node('aws-setup-code').value, 'nonsense');
  });

  it('Scenario: Given a company setup, when Sign in is chosen on the banner, then sign-in starts with no field, the progress shows and the page polls until signed in', async () => {
    let view = MANAGED;
    const f = await page({
      table: {
        'GET /api/aws/login': () => response(view),
        'POST /api/aws/login': response(WAITING),
      },
    });
    assert.equal(f.node('aws-banner').hidden, false);
    await f.click('aws-banner-sign-in');
    assert.deepEqual(f.requests.at(-1), { url: '/api/aws/login', method: 'POST', body: {} });
    assert.equal(f.node('aws-banner-text').textContent, WAITING.message);
    assert.equal(f.node('aws-banner-sign-in').disabled, true);
    assert.equal(f.timers.at(-1).ms > 0, true);
    view = READY;
    f.timers.at(-1).callback();
    await settle(5);
    assert.equal(f.node('aws-banner').hidden, true);
    assert.equal(f.node('aws-status').textContent, READY.message);
  });

  it('Scenario: Given a company setup, when Not now is chosen, then the banner closes for this page', async () => {
    const f = await page({ table: { 'GET /api/aws/login': response(MANAGED) } });
    await f.click('aws-banner-dismiss');
    assert.equal(f.node('aws-banner').hidden, true);
    assert.deepEqual(f.asked(), ['GET /api/aws/login']);
  });

  it('Scenario: Given the web portal or a runner without AWS sign-in, when the page loads, then nothing is offered', async () => {
    const web = await page({ web: true, table: { 'GET /api/aws/login': response(MANAGED) } });
    // index.html ships the section and the banner hidden; the web portal never asks to show them.
    assert.deepEqual(web.asked(), []);
    const hosted = await page({ table: { 'GET /api/aws/login': response({ available: false }) } });
    assert.equal(hosted.node('aws-company').hidden, true);
    assert.equal(hosted.node('aws-banner').hidden, true);
  });
});
