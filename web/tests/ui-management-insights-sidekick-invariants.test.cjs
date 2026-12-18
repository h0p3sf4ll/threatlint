'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  descendants,
  loadWithKernel,
  response,
  settle,
} = require('./helpers/dom.cjs');

const VIEWS = [
  'sk-vreports',
  'sk-find',
  'sk-loadouts',
  'sk-reports',
  'sk-trends',
  'sk-avit',
  'sk-triage',
  'sk-actions',
];
const HOSTILE = '<img src=x onerror=alert(1)>';

// A copy of the helper in the sibling invariants files; shared helpers are not edited here.
async function until(predicate, turns = 60) {
  for (let turn = 0; turn < turns; turn++) {
    if (predicate()) return;
    await settle();
  }
  assert.fail('the expected state was never reached');
}

/** Records listeners so a test can call one directly and see what it throws. */
class ListeningElement extends FakeElement {
  addEventListener(type, listener, options) {
    this.listeners = this.listeners || {};
    this.listeners[type] = listener;
    super.addEventListener(type, listener, options);
  }

  getBoundingClientRect() {
    return { left: 0, top: 0, width: 520, height: 220 };
  }
}

/**
 * Sidekick with a fake server. `routes` maps "METHOD url" (or a url prefix ending in "*") to a
 * handler returning the JSON payload. Poll delays are queued and released by tick().
 */
function sidekick({
  routes = {},
  confirmAnswer = true,
  promptAnswer = '',
  withCharts = false,
} = {}) {
  const requests = [];
  const confirms = [];
  const prompts = [];
  const toasts = [];
  const warns = [];
  const downloads = [];
  const timers = [];
  const document = createDocument({ Element: ListeningElement });
  document.createElementNS = (namespace, tag) => document.createElement(tag);
  for (const view of VIEWS) document.register(`${view}-body`);
  document.addEventListener('threatlint:toast', event => toasts.push(event.detail));
  const location = { href: '' };
  const route = (method, url) => {
    const exact = routes[`${method} ${url}`];
    if (exact) return exact;
    const prefix = Object.keys(routes).find(
      key => key.endsWith('*') && `${method} ${url}`.startsWith(key.slice(0, -1)),
    );
    return prefix ? routes[prefix] : null;
  };
  const transport = async (url, init = {}) => {
    const method = init.method || 'GET';
    const body = init.body ? JSON.parse(init.body) : undefined;
    requests.push({ method, url, body });
    const handler = route(method, url);
    if (handler) return response(handler(body));
    if (url === '/api/sidekick/loadouts') return response({ loadouts: {}, powered: {} });
    if (url === '/api/sidekick/orgs') return response({ organizations: ['org-a'] });
    return response({});
  };
  const profile = {
    fetch: transport,
    url: url => `${url}?_profile=user-1`,
  };
  const window = new EventTarget();
  Object.assign(window, { ThreatlintProfile: profile, innerWidth: 1000, print() {} });
  const globals = {
    document,
    window,
    fetch: () => {
      throw new Error('Unscoped transport must not be used');
    },
    confirm: message => {
      confirms.push(message);
      return confirmAnswer;
    },
    prompt: message => {
      prompts.push(message);
      return promptAnswer;
    },
    URL: {
      createObjectURL: blob => {
        downloads.push(blob);
        return 'blob:fixture';
      },
    },
    Blob,
    Node: FakeElement,
    CustomEvent: DetailEvent,
    Event,
    setTimeout: action => {
      timers.push(action);
      return timers.length;
    },
    clearTimeout() {},
    console: { warn: (...args) => warns.push(args), log() {}, error: console.error },
  };
  if (withCharts) loadWithKernel('charts.js', globals);
  loadWithKernel('sidekick.js', globals);
  Object.assign(window, { location });
  const body = view => document.getElementById(`${view}-body`);
  return {
    document,
    window,
    profile,
    requests,
    confirms,
    prompts,
    toasts,
    warns,
    downloads,
    location,
    body,
    show: async (view, ready) => {
      document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view } }));
      await until(() => ready(body(view)));
    },
    tick: async () => {
      for (const action of timers.splice(0)) action();
      await settle(3);
    },
    buttonIn: (view, label) =>
      body(view)
        .querySelectorAll('button')
        .find(item => item.textContent === label),
    jobs: () =>
      requests.filter(request => request.method === 'POST' && request.url === '/api/sidekick/jobs'),
  };
}

const hasButton = label => root =>
  root.querySelectorAll('button').some(item => item.textContent === label);

async function exportMissing(names) {
  const page = sidekick({
    routes: {
      'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }),
      'GET /api/sidekick/jobs/job-1': () => ({
        state: 'done',
        result: {
          results: names.map(repo => ({ repo, status: 'missing' })),
        },
      }),
    },
  });
  await page.show('sk-find', hasButton('Find'));
  page.buttonIn('sk-find', 'Find').click();
  await settle(3);
  await page.tick();
  await until(() => Boolean(page.buttonIn('sk-find', 'Export missing (.csv)')));
  page.buttonIn('sk-find', 'Export missing (.csv)').click();
  assert.equal(page.downloads.length, 1);
  return page.downloads[0].text();
}

describe('Feature: the missing-repositories CSV neutralises spreadsheet formulas', () => {
  const cases = [
    ['=HYPERLINK("http://x")', '"\'=HYPERLINK(""http://x"")"'],
    ['+1', "'+1"],
    ['-2', "'-2"],
    ['@SUM(A1)', "'@SUM(A1)"],
    ['\tlead', "'\tlead"],
    ['shop,api', '"shop,api"'],
    ['say "hi"', '"say ""hi"""'],
    ['two\nlines', '"two\nlines"'],
    ['shop', 'shop'],
  ];
  for (const [name, cell] of cases) {
    it(
      `Scenario: Given the repository ${JSON.stringify(name)} when exported then the cell is ` +
        `${JSON.stringify(cell)}`,
      async () => {
        assert.equal(await exportMissing([name]), `repository\n${cell}\n`);
      },
    );
  }

  // Like the server's csvCell, a leading carriage return is prefixed, and a cell holding one is
  // quoted so the row cannot be split.
  const carriageReturns = [
    ['\r=1', '"\'\r=1"'],
    ['\rplain', '"\'\rplain"'],
    ['\r\n=1', '"\'\r\n=1"'],
    ['\r\r@SUM(A1)', '"\'\r\r@SUM(A1)"'],
    ['two\rlines', '"two\rlines"'],
  ];
  for (const [name, cell] of carriageReturns) {
    it(
      `Scenario: Given the repository ${JSON.stringify(name)} with a carriage return when ` +
        `exported then the cell is ${JSON.stringify(cell)}`,
      async () => {
        assert.equal(await exportMissing([name]), `repository\n${cell}\n`);
      },
    );
  }
});

describe('Feature: Sidekick requests and downloads use the signed-in profile', () => {
  it(
    'Scenario: Given the profile fetch is replaced after load when a view loads then the ' +
      'new transport is used',
    async () => {
      const page = sidekick();
      const later = [];
      const previous = page.profile.fetch;
      page.profile.fetch = async (url, init) => {
        later.push(url);
        return previous(url, init);
      };
      await page.show('sk-find', hasButton('Find'));
      assert.deepEqual(later, ['/api/sidekick/loadouts', '/api/sidekick/orgs']);
    },
  );

  it(
    'Scenario: Given a saved run when its workbook is downloaded then the URL is ' +
      'profile-scoped',
    async () => {
      const run = { id: 'run-1', created_at: '2026-01-02T03:04:05Z', loadout: 'team', rows: 1 };
      const page = sidekick({ routes: { 'GET /api/sidekick/runs*': () => ({ runs: [run] }) } });
      await page.show('sk-reports', hasButton('Workbook'));
      page.buttonIn('sk-reports', 'Workbook').click();
      assert.equal(page.window.location.href, '/api/sidekick/runs/run-1/workbook?_profile=user-1');
    },
  );

  it(
    'Scenario: Given a finished vReport job when its workbook is downloaded then the URL is ' +
      'profile-scoped',
    async () => {
      const page = sidekick({
        routes: {
          'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }),
          'GET /api/sidekick/jobs/job-1': () => ({
            state: 'done',
            result: { rows: 1, failed: 0, runId: 'run-7' },
          }),
        },
      });
      await page.show('sk-vreports', hasButton('Generate vReport'));
      page.buttonIn('sk-vreports', 'Generate vReport').click();
      await settle(3);
      await page.tick();
      await until(() => Boolean(page.buttonIn('sk-vreports', 'Download workbook')));
      page.buttonIn('sk-vreports', 'Download workbook').click();
      assert.equal(page.window.location.href, '/api/sidekick/runs/run-7/workbook?_profile=user-1');
    },
  );

  it('Scenario: Given hostile repository text when rows render then it stays text', async () => {
    const run = { id: 'run-1', created_at: '2026-01-02T03:04:05Z', loadout: HOSTILE, rows: 1 };
    const page = sidekick({ routes: { 'GET /api/sidekick/runs*': () => ({ runs: [run] }) } });
    await page.show('sk-reports', hasButton('Workbook'));
    const cells = page.body('sk-reports').querySelectorAll('td');
    assert.equal(
      cells.some(cell => cell.textContent === HOSTILE),
      true,
    );
    assert.equal(descendants(page.body('sk-reports'), item => item.tagName === 'IMG').length, 0);
  });
});

describe('Feature: destructive Sidekick actions ask first', () => {
  it(
    'Scenario: Given the confirmation is declined when a loadout is deleted then nothing is ' +
      'sent',
    async () => {
      const page = sidekick({
        confirmAnswer: false,
        routes: {
          'GET /api/sidekick/loadouts': () => ({ loadouts: { team: [] }, powered: {} }),
        },
      });
      await page.show('sk-loadouts', hasButton('Delete'));
      page.buttonIn('sk-loadouts', 'Delete').click();
      await settle(3);
      assert.deepEqual(page.confirms, ['Delete loadout team?']);
      assert.equal(
        page.requests.some(request => request.method === 'DELETE'),
        false,
      );
    },
  );

  it('Scenario: Given the confirmation is declined when a run is deleted then nothing is sent', async () => {
    const run = { id: 'run-1', created_at: '2026-01-02T03:04:05Z', rows: 1 };
    const page = sidekick({
      confirmAnswer: false,
      routes: { 'GET /api/sidekick/runs*': () => ({ runs: [run] }) },
    });
    await page.show('sk-reports', hasButton('Delete'));
    page.buttonIn('sk-reports', 'Delete').click();
    await settle(3);
    assert.deepEqual(page.confirms, ['Delete this run and its workbook?']);
    assert.equal(
      page.requests.some(request => request.method === 'DELETE'),
      false,
    );
  });

  for (const reason of ['', '   ']) {
    it(
      `Scenario: Given the reason ${JSON.stringify(reason)} when closing all matching AVITs ` +
        'then no confirmation or job follows',
      async () => {
        const page = sidekick();
        await page.show('sk-avit', hasButton('Close all matching'));
        page.body('sk-avit').querySelector('textarea').value = reason;
        page.buttonIn('sk-avit', 'Close all matching').click();
        await settle(3);
        assert.deepEqual(page.confirms, []);
        assert.equal(page.jobs().length, 0);
        assert.deepEqual(
          page.toasts.map(toast => toast.message),
          ['A reason is required'],
        );
      },
    );
  }

  it(
    'Scenario: Given an error toast and a success toast, when sidekick sends them, then each ' +
      'detail has exactly the keys message and error (true, then left undefined) and only ' +
      'the error is also written once with console.warn',
    async () => {
      const page = sidekick({
        routes: { 'POST /api/sidekick/owner-cache/clear': () => ({ cleared: 3 }) },
      });
      await page.show('sk-avit', hasButton('Close all matching'));
      page.buttonIn('sk-avit', 'Close all matching').click();
      await settle(3);
      page.document.register('sk-ownership-body');
      await page.show('sk-ownership', hasButton('Clear cache'));
      page.buttonIn('sk-ownership', 'Clear cache').click();
      await until(() => page.toasts.length === 2);
      assert.deepEqual(
        page.toasts.map(detail => Object.keys(detail)),
        [
          ['message', 'error'],
          ['message', 'error'],
        ],
      );
      assert.equal(page.toasts[0].message, 'A reason is required');
      assert.equal(page.toasts[0].error, true);
      assert.equal(page.toasts[1].message, 'Cleared 3 cached lookups');
      assert.equal(page.toasts[1].error, undefined);
      assert.deepEqual(page.warns, [['A reason is required']]);
    },
  );

  for (const accepted of [false, true]) {
    it(
      `Scenario: Given a reason and ${accepted ? 'an accepted' : 'a declined'} confirmation when ` +
        `closing all matching AVITs then ${accepted ? 'one job' : 'no job'} starts`,
      async () => {
        const page = sidekick({
          confirmAnswer: accepted,
          routes: { 'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }) },
        });
        await page.show('sk-avit', hasButton('Close all matching'));
        page.body('sk-avit').querySelector('textarea').value = 'Repository retired';
        page.buttonIn('sk-avit', 'Close all matching').click();
        await settle(3);
        assert.equal(page.confirms.length, 1);
        assert.equal(page.jobs().length, accepted ? 1 : 0);
        if (accepted) {
          assert.equal(page.jobs()[0].body.kind, 'avit-close');
          assert.equal(page.jobs()[0].body.reason, 'Repository retired');
        }
      },
    );
  }

  async function closeSelected(reason, confirmAnswer) {
    const row = { sys_id: 'a'.repeat(32), number: 'AVIT0000001', state: '1', active: 'true' };
    const page = sidekick({
      confirmAnswer,
      routes: {
        'POST /api/sidekick/avit/search': () => ({ rows: [row], total: 1 }),
        'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }),
      },
    });
    await page.show('sk-avit', hasButton('Search'));
    page.buttonIn('sk-avit', 'Search').click();
    await until(() => Boolean(page.body('sk-avit').querySelector('input[type=checkbox]')));
    page.body('sk-avit').querySelector('input[type=checkbox]').checked = true;
    page.body('sk-avit').querySelector('textarea').value = reason;
    page.buttonIn('sk-avit', 'Close selected').click();
    await settle(3);
    return page;
  }

  it(
    'Scenario: Given a selected AVIT and no reason when closing selected then nothing is ' +
      'asked or sent',
    async () => {
      const page = await closeSelected('', true);
      assert.deepEqual(page.confirms, []);
      assert.equal(page.jobs().length, 0);
      // No "Select AVITs first" toast: the selection was read, the empty reason stopped it.
      assert.deepEqual(page.toasts, []);
    },
  );

  it(
    'Scenario: Given a selected AVIT and a reason when the confirmation is declined then no ' +
      'job starts',
    async () => {
      const page = await closeSelected('Repository retired', false);
      assert.deepEqual(page.confirms, ['Close 1 AVITs?']);
      assert.equal(page.jobs().length, 0);
    },
  );

  it(
    'Scenario: Given a selected AVIT and a reason when the confirmation is accepted then one ' +
      'close job carries the records with their AVIT numbers and the reason',
    async () => {
      const page = await closeSelected('Repository retired', true);
      assert.deepEqual(page.confirms, ['Close 1 AVITs?']);
      assert.deepEqual(
        page.jobs().map(job => job.body),
        [
          {
            kind: 'avit-close',
            reason: 'Repository retired',
            records: [{ sysId: 'a'.repeat(32), number: 'AVIT0000001', state: '1', active: 'true' }],
          },
        ],
      );
    },
  );

  it('Scenario: Given the confirmation is declined when bulk triage starts then no job runs', async () => {
    const page = sidekick({ confirmAnswer: false });
    await page.show('sk-triage', hasButton('Triage all matching findings'));
    page.buttonIn('sk-triage', 'Triage all matching findings').click();
    await settle(3);
    assert.equal(page.confirms.length, 1);
    assert.equal(page.jobs().length, 0);
  });

  const action = {
    id: 'action-1',
    kind: 'avit_close',
    reversible: true,
    succeeded: 2,
    failed: 0,
    created_at: '2026-01-02T03:04:05Z',
  };
  const history = {
    'GET /api/sidekick/actions?limit=300': () => ({ actions: [action], stats: { runs: 1 } }),
    'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }),
  };
  for (const answer of [null, '']) {
    it(
      `Scenario: Given the prompt answer ${JSON.stringify(answer)} when a closure is reversed ` +
        'then no job starts',
      async () => {
        const page = sidekick({ promptAnswer: answer, routes: history });
        await page.show('sk-actions', hasButton('Reverse'));
        page.buttonIn('sk-actions', 'Reverse').click();
        await settle(3);
        assert.equal(page.prompts.length, 1);
        assert.equal(page.jobs().length, 0);
      },
    );
  }

  it(
    'Scenario: Given a whitespace-only prompt answer when a closure is reversed then no job ' +
      'starts and no panel is added',
    async () => {
      const page = sidekick({ promptAnswer: '   ', routes: history });
      await page.show('sk-actions', hasButton('Reverse'));
      page.buttonIn('sk-actions', 'Reverse').click();
      await settle(3);
      assert.equal(page.prompts.length, 1);
      assert.equal(page.jobs().length, 0);
      assert.equal(page.buttonIn('sk-actions', 'Stop'), undefined);
    },
  );

  it('Scenario: Given a reason when a closure is reversed then the reversal job carries it', async () => {
    const page = sidekick({ promptAnswer: 'Closed by mistake', routes: history });
    await page.show('sk-actions', hasButton('Reverse'));
    page.buttonIn('sk-actions', 'Reverse').click();
    await settle(3);
    assert.deepEqual(
      page.jobs().map(job => job.body),
      [{ kind: 'avit-reverse', actionId: 'action-1', reason: 'Closed by mistake' }],
    );
  });

  it('Scenario: Given the confirmation is declined when history is purged then nothing is sent', async () => {
    const page = sidekick({ confirmAnswer: false, routes: history });
    await page.show('sk-actions', hasButton('Reverse'));
    page.buttonIn('sk-actions', 'Delete older entries').click();
    await settle(3);
    assert.match(page.confirms[0], /^Delete history older than 90 days\?/);
    const purges = page.requests.filter(request => request.url.endsWith('/purge'));
    assert.equal(purges.length, 0);
  });
});

async function runningTriage() {
  let state = 'running';
  const page = sidekick({
    routes: {
      'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }),
      'GET /api/sidekick/jobs/job-1': () => ({
        state,
        progress: { triaged: 3 },
        log: [],
        result: { triaged: 3, seeds: 1 },
      }),
    },
  });
  await page.show('sk-triage', hasButton('Triage all matching findings'));
  page.buttonIn('sk-triage', 'Triage all matching findings').click();
  await settle(3);
  await page.tick();
  await until(() => Boolean(page.buttonIn('sk-triage', 'Stop')));
  return {
    page,
    finish: () => {
      state = 'done';
    },
  };
}

const textIn = (root, text) => descendants(root, node => node.textContent === text).length > 0;
const cancels = page => page.requests.filter(request => request.url.endsWith('/cancel'));
const polls = page => page.requests.filter(request => request.url === '/api/sidekick/jobs/job-1');

describe('Feature: only the Stop button cancels a server job', () => {
  it('Scenario: Given a running job when Stop is clicked then the cancel request is sent', async () => {
    const { page } = await runningTriage();
    page.buttonIn('sk-triage', 'Stop').click();
    await settle(3);
    assert.deepEqual(
      cancels(page).map(request => request.url),
      ['/api/sidekick/jobs/job-1/cancel'],
    );
  });

  it(
    'Scenario: Given a running job when the view is shown again then nothing is cancelled, ' +
      'Stop stays and the completion summary reaches the visible body',
    async () => {
      const { page, finish } = await runningTriage();
      const before = polls(page).length;
      const stop = page.buttonIn('sk-triage', 'Stop');
      await page.show('sk-triage', hasButton('Triage all matching findings'));
      assert.equal(page.buttonIn('sk-triage', 'Stop'), stop);
      await page.tick();
      finish();
      await page.tick();
      assert.ok(polls(page).length > before);
      assert.equal(cancels(page).length, 0);
      assert.equal(textIn(page.body('sk-triage'), 'Done'), true);
      assert.equal(textIn(page.body('sk-triage'), '3 findings triaged from 1 seeds.'), true);
    },
  );
});

const loadoutLoads = page =>
  page.requests.filter(request => request.url === '/api/sidekick/loadouts').length;
const historyLoads = page =>
  page.requests.filter(request => request.url === '/api/sidekick/actions?limit=300').length;

describe('Feature: showing a Sidekick view again while one of its jobs runs', () => {
  it(
    'Scenario: Given a running AVIT closure when its view is shown again then Stop stays ' +
      'and the completion summary reaches the visible body',
    async () => {
      let state = 'running';
      const page = sidekick({
        routes: {
          'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }),
          'GET /api/sidekick/jobs/job-1': () => ({
            state,
            progress: {},
            log: [],
            result: { closed: 2, failed: 0 },
          }),
        },
      });
      await page.show('sk-avit', hasButton('Close all matching'));
      page.body('sk-avit').querySelector('.sk-textarea').value = 'Accepted risk';
      page.buttonIn('sk-avit', 'Close all matching').click();
      await settle(3);
      await page.tick();
      await until(() => Boolean(page.buttonIn('sk-avit', 'Stop')));
      const stop = page.buttonIn('sk-avit', 'Stop');
      await page.show('sk-avit', hasButton('Close all matching'));
      assert.equal(page.buttonIn('sk-avit', 'Stop'), stop);
      state = 'done';
      await page.tick();
      const summary = '2 closed, 0 failed. Reverse it from Actions history if needed.';
      assert.equal(textIn(page.body('sk-avit'), summary), true);
      assert.equal(textIn(page.body('sk-avit'), 'Done'), true);
      assert.equal(cancels(page).length, 0);
    },
  );

  // Two runs share the vReport result panel when the button is clicked twice; the panel is kept
  // for as long as either of them polls.
  it(
    'Scenario: Given two vReport runs on one panel when the first ends and the view is shown ' +
      'again then the body is kept and the second run keeps its Stop',
    async () => {
      let jobs = 0;
      const states = { 'job-1': 'running', 'job-2': 'running' };
      const job = id => () => ({
        state: states[id],
        progress: {},
        log: [],
        result: { rows: 1, failed: 0, runId: `run-${id}` },
      });
      const page = sidekick({
        routes: {
          'POST /api/sidekick/jobs': () => ({ jobId: `job-${++jobs}` }),
          'GET /api/sidekick/jobs/job-1': job('job-1'),
          'GET /api/sidekick/jobs/job-2': job('job-2'),
        },
      });
      await page.show('sk-vreports', hasButton('Generate vReport'));
      page.buttonIn('sk-vreports', 'Generate vReport').click();
      await settle(3);
      page.buttonIn('sk-vreports', 'Generate vReport').click();
      await settle(3);
      await page.tick();
      assert.equal(page.jobs().length, 2);
      states['job-1'] = 'done';
      await page.tick();
      const stop = page.buttonIn('sk-vreports', 'Stop');
      assert.ok(stop, 'the second run still shows Stop');
      const loads = loadoutLoads(page);
      page.document.dispatchEvent(
        new DetailEvent('threatlint:view', { detail: { view: 'sk-vreports' } }),
      );
      await settle(6);
      assert.equal(loadoutLoads(page), loads, 'the view is not loaded again');
      assert.equal(page.buttonIn('sk-vreports', 'Stop'), stop);
      assert.equal(cancels(page).length, 0);
      states['job-2'] = 'done';
      await page.tick();
      page.document.dispatchEvent(
        new DetailEvent('threatlint:view', { detail: { view: 'sk-vreports' } }),
      );
      await until(() => loadoutLoads(page) === loads + 1);
    },
  );

  it(
    'Scenario: Given a reversal panel removed by a later reload of the history when the view ' +
      'is shown again then the body is rebuilt',
    async () => {
      const page = sidekick({
        promptAnswer: 'Closed by mistake',
        routes: {
          'GET /api/sidekick/actions?limit=300': () => ({
            actions: [
              {
                id: 'action-1',
                kind: 'avit_close',
                reversible: true,
                succeeded: 2,
                failed: 0,
                created_at: '2026-01-02T03:04:05Z',
              },
            ],
            stats: { runs: 1 },
          }),
          'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }),
          'GET /api/sidekick/jobs/job-1': () => ({ state: 'running', progress: {}, log: [] }),
          'POST /api/sidekick/actions/purge': () => ({ removed: 0 }),
        },
      });
      await page.show('sk-actions', hasButton('Reverse'));
      page.buttonIn('sk-actions', 'Reverse').click();
      await settle(3);
      await page.tick();
      assert.ok(page.buttonIn('sk-actions', 'Stop'), 'the reversal is running');
      page.buttonIn('sk-actions', 'Delete older entries').click();
      await until(() => !page.buttonIn('sk-actions', 'Stop'));
      const loads = historyLoads(page);
      await page.show('sk-actions', hasButton('Reverse'));
      await settle(3);
      assert.equal(historyLoads(page), loads + 1, 'the history is loaded again');
    },
  );

  it(
    'Scenario: Given a loadout refresh whose completion re-renders the view when the view is ' +
      'shown again then the body is rebuilt',
    async () => {
      const page = sidekick({
        routes: {
          'GET /api/sidekick/loadouts': () => ({
            loadouts: {},
            powered: { team: { label: 'Team', entries: [] } },
          }),
          'POST /api/sidekick/jobs': () => ({ jobId: 'job-1' }),
          'GET /api/sidekick/jobs/job-1': () => ({ state: 'done', progress: {}, log: [] }),
        },
      });
      await page.show('sk-loadouts', hasButton('Refresh'));
      const first = loadoutLoads(page);
      page.buttonIn('sk-loadouts', 'Refresh').click();
      await settle(3);
      await page.tick();
      await until(() => loadoutLoads(page) === first + 1);
      await settle(3);
      await page.show('sk-loadouts', hasButton('Refresh'));
      await until(() => loadoutLoads(page) === first + 2);
      assert.equal(page.buttonIn('sk-loadouts', 'Stop'), undefined);
    },
  );

  it(
    'Scenario: Given a job whose start was refused when the view is shown again then the ' +
      'body is rebuilt',
    async () => {
      const page = sidekick({
        routes: {
          'POST /api/sidekick/jobs': () => {
            throw new Error('The job could not start.');
          },
        },
      });
      await page.show('sk-vreports', hasButton('Generate vReport'));
      page.buttonIn('sk-vreports', 'Generate vReport').click();
      await settle(3);
      const loads = loadoutLoads(page);
      page.document.dispatchEvent(
        new DetailEvent('threatlint:view', { detail: { view: 'sk-vreports' } }),
      );
      await until(() => loadoutLoads(page) === loads + 1);
    },
  );
});

describe('Feature: the Sidekick trend chart', () => {
  const trends = {
    headline: { posture: 'Improving', delta: -2, percent: -10 },
    baseline: { created_at: '2026-01-01T00:00:00Z' },
    current: { created_at: '2026-02-01T00Z' },
    likeForLike: false,
    movers: [],
    series: [
      { date: '2026-01-01', totalVulns: 5, criticalOver60d: 2 },
      { date: '2026-02-01', totalVulns: 3, criticalOver60d: 1 },
    ],
  };

  const trendsPage = () =>
    sidekick({ withCharts: true, routes: { 'GET /api/sidekick/trends*': () => trends } });
  const drawn = root => Boolean(root.querySelector('.chart-hit'));

  it(
    'Scenario: Given the trend chart when the pointer moves over it and leaves then its own ' +
      'tooltip shows the value and the date as text and hides again',
    async () => {
      const page = trendsPage();
      await page.show('sk-trends', drawn);
      const body = page.body('sk-trends');
      const tooltips = body.querySelectorAll('.chart-tooltip');
      assert.equal(tooltips.length, 1, 'one tooltip, inside the trends view');
      const [tooltip] = tooltips;
      assert.equal(tooltip.id, '', 'no id: #chart-tooltip belongs to the Metrics view');
      assert.equal(tooltip.getAttribute('role'), 'tooltip');
      assert.equal(tooltip.hidden, true);
      const hit = body.querySelector('.chart-hit');
      hit.listeners.pointermove({ clientX: 100, clientY: 50 });
      assert.equal(tooltip.hidden, false);
      assert.deepEqual(
        tooltip.children.map(child => [child.tagName, child.textContent]),
        [
          ['STRONG', '5'],
          ['SPAN', '2026-01-01'],
        ],
      );
      assert.equal(tooltip.getAttribute('style'), null, 'positioned through CSSOM only');
      hit.listeners.pointerleave({});
      assert.equal(tooltip.hidden, true);
    },
  );

  it(
    'Scenario: Given the trend chart when it renders and the measure changes then its label ' +
      'names the measure',
    async () => {
      const page = trendsPage();
      await page.show('sk-trends', drawn);
      const body = page.body('sk-trends');
      const svg = () => body.querySelector('.chart-svg');
      assert.equal(svg().getAttribute('aria-label'), 'Open vulnerabilities over time');
      const first = svg();
      const measure = body.querySelectorAll('select')[2];
      measure.value = 'criticalOver60d';
      measure.dispatchEvent(new Event('change'));
      await until(() => svg() && svg() !== first);
      assert.equal(svg().getAttribute('aria-label'), 'Critical over 60 days over time');
    },
  );

  it(
    'Scenario: Given the trends view when the measure changes then the tooltip in the current ' +
      "body is the one the redrawn chart fills, with the new measure's value",
    async () => {
      const page = trendsPage();
      await page.show('sk-trends', drawn);
      const body = page.body('sk-trends');
      const first = body.querySelector('.chart-tooltip');
      const measure = body.querySelectorAll('select')[2];
      assert.equal(measure.value, 'totalVulns', 'the default measure');
      measure.value = 'criticalOver60d';
      measure.dispatchEvent(new Event('change'));
      await until(() => {
        const now = body.querySelector('.chart-tooltip');
        return Boolean(now && now !== first && body.querySelector('.chart-hit'));
      });
      const tooltip = body.querySelector('.chart-tooltip');
      assert.equal(tooltip.hidden, true);
      body.querySelector('.chart-hit').listeners.pointermove({ clientX: 500, clientY: 50 });
      assert.equal(tooltip.hidden, false);
      assert.equal(tooltip.children[0].textContent, '1');
      assert.equal(body.contains(first), false, 'the first tooltip left with its chart');
    },
  );
});

/**
 * Runs `body` with Node's unhandled-rejection listeners (node:test's among them) set aside, and
 * returns the reasons that went unhandled meanwhile. A copy of the helper in
 * ui-operations-satellites-invariants.test.cjs; shared helpers are not edited here.
 */
async function collectUnhandledRejections(body) {
  const seen = [];
  const saved = process.listeners('unhandledRejection');
  const listener = reason => seen.push(reason);
  process.removeAllListeners('unhandledRejection');
  process.on('unhandledRejection', listener);
  try {
    await body();
  } finally {
    process.off('unhandledRejection', listener);
    for (const handler of saved) process.on('unhandledRejection', handler);
  }
  return seen;
}

describe('Feature: the Sidekick action history when its load fails', () => {
  it(
    'Scenario: Given /api/sidekick/actions answers 404 "Unknown API route", when the Actions ' +
      'history is shown, then the history area says so as a warning note, as the trends ' +
      'loader does, and nothing goes unhandled',
    async () => {
      const page = sidekick();
      const previous = page.profile.fetch;
      page.profile.fetch = async (url, init) =>
        url === '/api/sidekick/actions?limit=300'
          ? response({ error: 'Unknown API route' }, { status: 404 })
          : previous(url, init);
      const unhandled = await collectUnhandledRejections(async () => {
        await page.show('sk-actions', hasButton('Delete older entries'));
        await settle(6);
      });
      const body = page.body('sk-actions');
      assert.equal(body.children.length, 2, 'the Keep card and the history area');
      assert.deepEqual(
        body.children[1].children.map(item => [item.tagName, item.className, item.textContent]),
        [['P', 'field-note small fp-status-warn', 'Unknown API route']],
      );
      assert.deepEqual(unhandled, []);
    },
  );

  it(
    'Scenario: Given the history route fails with a hostile error text, when the Actions ' +
      'history is shown, then the note shows it as text',
    async () => {
      const page = sidekick();
      const previous = page.profile.fetch;
      page.profile.fetch = async (url, init) =>
        url === '/api/sidekick/actions?limit=300'
          ? response({ error: HOSTILE }, { status: 500 })
          : previous(url, init);
      await page.show('sk-actions', root => textIn(root, HOSTILE));
      assert.equal(descendants(page.body('sk-actions'), item => item.tagName === 'IMG').length, 0);
    },
  );
});

/** A 200 whose body is not JSON: api() reads it as {}. */
const notJson = () => ({
  ok: true,
  status: 200,
  json: async () => {
    throw new SyntaxError('Unexpected token < in JSON at position 0');
  },
});
const asShown = area => area.children.map(item => [item.tagName, item.className, item.textContent]);

/**
 * Shows `view` twice with `url` answered by `answer`, and returns what its result area (the body's
 * child at `area`) holds after each showing and the reasons left unhandled meanwhile. `options`
 * builds the page, as sidekick() takes them.
 */
async function showTwice(view, ready, url, answer, area, options = {}) {
  const page = sidekick(options);
  const previous = page.profile.fetch;
  let loads = 0;
  page.profile.fetch = async (requested, init) => {
    if (!requested.startsWith(url)) return previous(requested, init);
    loads += 1;
    return answer();
  };
  const shown = [];
  const unhandled = await collectUnhandledRejections(async () => {
    for (let showing = 1; showing <= 2; showing++) {
      await page.show(view, ready);
      await until(() => loads === showing);
      await settle(6);
      shown.push(asShown(page.body(view).children[area]));
    }
  });
  return { shown, unhandled: unhandled.map(reason => reason?.name) };
}

// Answers of the history route with a success status that the loader cannot use: no actions
// list or no stats object.
const UNUSABLE_HISTORY = [
  ['200 with a body that is not JSON', notJson],
  ['200 with {}', () => response({})],
  ['200 with actions but no stats', () => response({ actions: [] })],
  ['200 with stats but no actions', () => response({ stats: { runs: 0, oldest: null } })],
  ['200 with null', () => response(null)],
  ['204', () => response(null, { status: 204 })],
];

// Failed requests, and the warning note each one writes today: the error's own message.
const FAILED_REQUESTS = [
  [
    'a fetch that rejects',
    () => Promise.reject(new TypeError('Failed to fetch')),
    'Failed to fetch',
  ],
  [
    'a 404 with an error',
    () => response({ error: 'Unknown API route' }, { status: 404 }),
    'Unknown API route',
  ],
  ['a 500 with no error', () => response({}, { status: 500 }), 'Request failed (500)'],
];
const warning = text => [['P', 'field-note small fp-status-warn', text]];

describe('Feature: the Sidekick action history when its answer cannot be used', () => {
  for (const [given, answer, text] of FAILED_REQUESTS) {
    it(
      `Scenario: Given /api/sidekick/actions fails with ${given}, when the Actions history is ` +
        'shown and shown again, then the history area holds only the warning note with the ' +
        "error's message both times, and nothing goes unhandled",
      async () => {
        const { shown, unhandled } = await showTwice(
          'sk-actions',
          hasButton('Delete older entries'),
          '/api/sidekick/actions?limit=300',
          answer,
          1,
        );
        assert.deepEqual(shown, [warning(text), warning(text)]);
        assert.deepEqual(unhandled, []);
      },
    );
  }

  for (const [given, answer] of UNUSABLE_HISTORY) {
    it(
      `Scenario: Given /api/sidekick/actions answers ${given}, when the Actions history is ` +
        'shown and shown again, then the history area holds only the warning note "The action ' +
        'history could not be read." both times, and nothing goes unhandled',
      async () => {
        const { shown, unhandled } = await showTwice(
          'sk-actions',
          hasButton('Delete older entries'),
          '/api/sidekick/actions?limit=300',
          answer,
          1,
        );
        // Before, the area stayed blank and each load left a TypeError unhandled.
        const unread = warning('The action history could not be read.');
        assert.deepEqual(shown, [unread, unread]);
        assert.deepEqual(unhandled, []);
      },
    );
  }
});

// A trends answer the view draws in full, as in the trend chart scenarios above.
const USABLE_TRENDS = {
  headline: { posture: 'Improving', delta: -2, percent: -10 },
  baseline: { created_at: '2026-01-01T00:00:00Z' },
  current: { created_at: '2026-02-01T00:00:00Z' },
  likeForLike: false,
  movers: [],
  series: [{ date: '2026-01-01', totalVulns: 5 }],
};
const { headline: _headline, ...TRENDS_WITHOUT_HEADLINE } = USABLE_TRENDS;
// Answers of the trends route with a success status that the loader cannot use.
const UNUSABLE_TRENDS = [
  ['200 with a body that is not JSON', notJson],
  ['200 with {}', () => response({})],
  ['200 with a headline and nothing else', () => response({ headline: USABLE_TRENDS.headline })],
  ['200 with everything but the headline', () => response(TRENDS_WITHOUT_HEADLINE)],
  ['200 with null', () => response(null)],
  ['204', () => response(null, { status: 204 })],
];
const trendsShown = root => Boolean(root.querySelector('.sk-trends'));
const trendsWithout = key => {
  const { [key]: _gone, ...rest } = USABLE_TRENDS;
  return rest;
};
// One part each that usableTrends asks for, taken out of an answer that is otherwise whole.
const TRENDS_MISSING_ONE_PART = [
  ['the series', trendsWithout('series')],
  ['the movers', trendsWithout('movers')],
  ["the baseline run's date", { ...USABLE_TRENDS, baseline: {} }],
  ["the current run's date", { ...USABLE_TRENDS, current: {} }],
  ['the attribution of a like-for-like comparison', { ...USABLE_TRENDS, likeForLike: true }],
];

describe('Feature: the Sidekick trends when their answer cannot be used', () => {
  it('Scenario: Given a trends answer with every part, when the trends are shown and shown again, then the trends area draws its headline both times and nothing goes unhandled', async () => {
    const { shown, unhandled } = await showTwice(
      'sk-trends',
      trendsShown,
      '/api/sidekick/trends?',
      () => response(USABLE_TRENDS),
      1,
    );
    for (const area of shown) {
      assert.equal(area[0][1], 'sk-headline good');
      assert.match(area[0][2], /^Improving: open vulnerabilities/);
    }
    assert.equal(shown.length, 2);
    assert.deepEqual(unhandled, []);
  });

  for (const [given, answer, text] of FAILED_REQUESTS) {
    it(
      `Scenario: Given /api/sidekick/trends fails with ${given}, when the trends are shown and ` +
        "shown again, then the trends area holds only the warning note with the error's " +
        'message both times, and nothing goes unhandled',
      async () => {
        const { shown, unhandled } = await showTwice(
          'sk-trends',
          trendsShown,
          '/api/sidekick/trends?',
          answer,
          1,
        );
        assert.deepEqual(shown, [warning(text), warning(text)]);
        assert.deepEqual(unhandled, []);
      },
    );
  }

  for (const [given, answer] of UNUSABLE_TRENDS) {
    it(
      `Scenario: Given /api/sidekick/trends answers ${given}, when the trends are shown and ` +
        'shown again, then the trends area holds only the warning note "The trends could not ' +
        'be read." both times, and nothing goes unhandled',
      async () => {
        const { shown, unhandled } = await showTwice(
          'sk-trends',
          trendsShown,
          '/api/sidekick/trends?',
          answer,
          1,
        );
        // Before, the area kept its Loading… note and each load left a TypeError unhandled.
        const unread = warning('The trends could not be read.');
        assert.deepEqual(shown, [unread, unread]);
        assert.deepEqual(unhandled, []);
      },
    );
  }

  // Answers whole but for one part the view reads, on a page with charts.js, as index.html builds
  // it. Before the loader refused them, each kept the Loading… note and left a TypeError unhandled.
  for (const [part, answer] of TRENDS_MISSING_ONE_PART) {
    it(
      `Scenario: Given /api/sidekick/trends answers a report without ${part}, on a page with ` +
        'charts.js, when the trends are shown and shown again, then the trends area holds only ' +
        'the warning note "The trends could not be read." both times, and nothing goes unhandled',
      async () => {
        const { shown, unhandled } = await showTwice(
          'sk-trends',
          trendsShown,
          '/api/sidekick/trends?',
          () => response(answer),
          1,
          { withCharts: true },
        );
        const unread = warning('The trends could not be read.');
        assert.deepEqual(shown, [unread, unread]);
        assert.deepEqual(unhandled, []);
      },
    );
  }

  it(
    'Scenario: Given /api/sidekick/trends answers a report without the series, on a page ' +
      'without charts.js, when the trends are shown and shown again, then the trends area holds ' +
      'only the warning note "The trends could not be read." both times',
    async () => {
      const { shown, unhandled } = await showTwice(
        'sk-trends',
        trendsShown,
        '/api/sidekick/trends?',
        () => response(trendsWithout('series')),
        1,
      );
      // Before the loader refused it, this page drew the headline and the table without a chart,
      // because only the chart reads the series; the page as index.html builds it threw instead.
      const unread = warning('The trends could not be read.');
      assert.deepEqual(shown, [unread, unread]);
      assert.deepEqual(unhandled, []);
    },
  );

  it(
    'Scenario: Given a like-for-like trends answer with its attribution, on a page with ' +
      'charts.js, when the trends are shown and shown again, then the headline names the ' +
      'like-for-like comparison and the scope note follows it both times',
    async () => {
      const attribution = { raw: 3, fromScope: 1, fromExisting: 2 };
      const { shown, unhandled } = await showTwice(
        'sk-trends',
        trendsShown,
        '/api/sidekick/trends?',
        () => response({ ...USABLE_TRENDS, likeForLike: true, attribution }),
        1,
        { withCharts: true },
      );
      const [raw, fromScope, fromExisting] = [3, 1, 2].map(value => value.toLocaleString());
      for (const area of shown) {
        assert.equal(area[0][1], 'sk-headline good');
        assert.match(area[0][2], / · like-for-like over the repositories in both runs$/);
        assert.deepEqual(area[1], [
          'P',
          'field-note small subtle',
          `Of the raw change of ${raw}, ${fromScope} came from repositories joining or leaving ` +
            `the loadout and ${fromExisting} from the repositories in both runs.`,
        ]);
      }
      assert.equal(shown.length, 2);
      assert.deepEqual(unhandled, []);
    },
  );
});
