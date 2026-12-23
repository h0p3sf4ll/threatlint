'use strict';

// Characterisation pins for two consumers of the shell's threatlint:context snapshot:
// unified-workflows.js (ticket triage) and scan-import.js (scan report upload). Both receive the
// session API key in context.settings and must send it only through the profile's same-origin
// fetch, and only while the shell reports a ready model. Each runs the real web/public file.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  idsFromIndexHtml,
  loadPublicScript,
  loadWithKernel,
  plain,
  response,
  settle,
} = require('./helpers/dom.cjs');

const SESSION_KEY = 'synthetic-consumer-key-4b8e';
const SETTINGS = { provider: 'openai', model: 'fixture-model', openaiApiKey: SESSION_KEY };
const unbound = () => assert.fail('the unbound global fetch was used');
const fakeTimers = () => ({
  setTimeout: () => 0,
  clearTimeout() {},
  setInterval: () => 0,
  clearInterval() {},
});

/** A profile whose fetch records every request; route answers by URL and method. */
function profileFetch(route) {
  const requests = [];
  const fetch = async (url, init = {}) => {
    const body = init.body === undefined ? undefined : JSON.parse(init.body);
    const request = { url: String(url), method: init.method || 'GET', body };
    requests.push(request);
    return route(request) || response({});
  };
  // As with Acme open: every start names the organization its page shows.
  const startsFor = () => ({ organization: 'org_acme' });
  return { requests, profile: { ready: Promise.resolve(), fetch, startsFor } };
}

const carrying = requests =>
  requests.filter(item => JSON.stringify(item.body ?? '').includes(SESSION_KEY));

describe('Feature: ticket triage sends the session key only through the profile fetch', () => {
  async function triagePage(noTickets = '') {
    const document = createDocument({ ids: idsFromIndexHtml(), autoCreate: true });
    for (const tool of ['dojo', 'sonar']) {
      const panel = document.createElement('div');
      panel.className = 'scanner-review';
      panel.dataset.scannerTool = tool;
      document.body.append(panel);
    }
    const route = request =>
      request.url === '/api/issue-trackers/jira/triage' ? response({ id: 'job-1' }) : undefined;
    const { requests, profile } = profileFetch(route);
    const window = Object.assign(new EventTarget(), {
      ThreatlintProfile: Object.assign(profile, { noTickets: () => noTickets }),
    });
    loadPublicScript('unified-workflows.js', {
      document,
      window,
      fetch: unbound,
      CustomEvent: DetailEvent,
      ...fakeTimers(),
    });
    await settle(6);
    const node = id => document.getElementById(id);
    const triage = async context => {
      document.dispatchEvent(new DetailEvent('threatlint:context', { detail: context }));
      node('triage-source').value = 'jira';
      node('triage-source').dispatchEvent(new Event('change'));
      node('triage-ticket-refs').value = ' SEC-1, SEC-2 ';
      const form = node('triage-ticket-refs').closest('form');
      form.dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(6);
      return form;
    };
    return { requests, triage };
  }

  it(
    'Scenario: Given a ready model with a session key, when tickets are triaged, then one ' +
      'relative POST through the profile fetch carries the key with the references',
    async () => {
      const page = await triagePage();
      const form = await page.triage({ ready: true, settings: SETTINGS, session: { id: 's1' } });
      assert.ok(form.querySelector('[data-organization-results]'), 'where the results go');
      const sent = carrying(page.requests);
      assert.deepEqual(
        sent.map(item => [item.method, item.url]),
        [['POST', '/api/issue-trackers/jira/triage']],
      );
      assert.deepEqual(plain(sent[0].body), {
        ...SETTINGS,
        references: 'SEC-1, SEC-2',
        organization: 'org_acme',
      });
    },
  );

  it(
    'Scenario: Given an open organization whose trackers cannot be used, when tickets are triaged, ' +
      'then the form gives the reason instead of a way to Settings and nothing is posted',
    async () => {
      const page = await triagePage('No tracker of Acme can be used yet.');
      const form = await page.triage({ ready: true, settings: SETTINGS, session: { id: 's1' } });
      assert.deepEqual(
        page.requests.filter(item => item.method === 'POST'),
        [],
      );
      assert.match(form.textContent, /No tracker of Acme can be used yet\./);
      const [connect, start] = form.querySelectorAll('button');
      assert.equal(connect.hidden, true);
      assert.deepEqual(
        [start.disabled, start.title],
        [true, 'No tracker of Acme can be used yet.'],
      );
    },
  );

  it(
    'Scenario: Given no ready model, when tickets are triaged, then the form refuses ' +
      'and nothing is posted',
    async () => {
      const page = await triagePage();
      const form = await page.triage({ ready: false, settings: SETTINGS });
      assert.deepEqual(
        page.requests.filter(item => item.method === 'POST'),
        [],
      );
      const alert = form.querySelector('[role=alert]');
      assert.equal(
        alert.textContent,
        'Choose a model in Settings and authorize sharing before triaging tickets.',
      );
    },
  );
});

describe('Feature: scan report upload sends the session key only through the profile fetch', () => {
  function importPage() {
    const document = createDocument({ ids: idsFromIndexHtml(), autoCreate: true });
    const node = id => document.getElementById(id);
    const route = request => {
      if (request.url === '/api/sessions') return response([]);
      if (request.url === '/api/scan-import' && request.method === 'POST') {
        return response({ id: 'job-1', status: 'queued' });
      }
      if (request.url === '/api/scan-import') return response([]);
      return undefined;
    };
    const { requests, profile } = profileFetch(route);
    const window = Object.assign(new EventTarget(), {
      ThreatlintProfile: profile,
      ThreatlintPlatformControls: {
        batchControls: () => document.createElement('div'),
        batchOptions: () => ({}),
      },
    });
    // Stands in for the browser reader: every file reads as an empty JSON object.
    class FileReader {
      readAsDataURL() {
        this.result = 'data:application/json;base64,e30=';
        this.onload();
      }
    }
    // scan-import.js follows a job through poller-pager.js, loaded after the kernel as on the page.
    const context = loadWithKernel('poller-pager.js', {
      document,
      window,
      fetch: unbound,
      FileReader,
      CustomEvent: DetailEvent,
      Node: FakeElement,
      ...fakeTimers(),
    });
    loadWithKernel('scan-import.js', context);
    const upload = async context => {
      document.dispatchEvent(new DetailEvent('threatlint:context', { detail: context }));
      const input = node('scanimport-file');
      input.files = [{ name: 'scan.sarif', size: 2 }];
      input.dispatchEvent(new Event('change'));
      node('scanimport-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(8);
    };
    return { requests, upload };
  }

  it(
    'Scenario: Given a ready model with a session key, when a report is uploaded, then one ' +
      'relative POST through the profile fetch carries the key',
    async () => {
      const page = importPage();
      await page.upload({ ready: true, settings: SETTINGS });
      const sent = carrying(page.requests);
      assert.deepEqual(
        sent.map(item => [item.method, item.url]),
        [['POST', '/api/scan-import']],
      );
      const { provider, model, openaiApiKey, filename, organization } = sent[0].body;
      assert.deepEqual(
        { provider, model, openaiApiKey, filename, organization },
        { ...SETTINGS, filename: 'scan.sarif', organization: 'org_acme' },
      );
    },
  );

  it(
    'Scenario: Given a model that is not ready, when a report is uploaded, then it is ' +
      'imported without review and no key is sent',
    async () => {
      const page = importPage();
      await page.upload({ ready: false, settings: SETTINGS });
      const posted = page.requests.filter(item => item.method === 'POST');
      assert.deepEqual(
        posted.map(item => item.url),
        ['/api/scan-import'],
      );
      assert.deepEqual(carrying(page.requests), []);
      assert.equal(posted[0].body.provider, undefined);
    },
  );
});
