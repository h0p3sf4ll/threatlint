'use strict';

// Characterization tests for the scripts around the Sources and Runtime pages: review-source.js,
// two-shell.js, aws-parameters.js, codex-login.js, security-platform.js, scanners.js (with scanner-run.js, the
// view of a DefectDojo or SonarQube review set) and scan-import.js, plus the order index.html
// loads them in. Each runs the real web/public file against the fake DOM.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  idsFromIndexHtml,
  loadPublicScript,
  loadWithKernel,
  plain,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { rowsFor } = require('./helpers/hostile-urls.cjs');

const IDS = idsFromIndexHtml();

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((done, fail) => {
    resolve = done;
    reject = fail;
  });
  return { promise, resolve, reject };
}

function router(table) {
  return request => {
    for (const [pattern, reply] of table) {
      const hit = typeof pattern === 'string' ? request.url === pattern : pattern.test(request.url);
      if (hit) return typeof reply === 'function' ? reply(request) : reply;
    }
    return response({ error: `unexpected ${request.url}` }, { status: 404 });
  };
}

function recorder(route) {
  const requests = [];
  const fetch = async (url, init = {}) => {
    const body = init.body === undefined ? undefined : JSON.parse(init.body);
    const request = { url, method: init.method, init, body };
    requests.push(request);
    return route(request);
  };
  return { requests, fetch };
}

const fakeTimers = () => ({
  setTimeout: () => 0,
  clearTimeout() {},
  setInterval: () => 0,
  clearInterval() {},
});

/** Timers a scenario runs by hand: every pending timeout and interval is listed with its delay. */
function recordingTimers() {
  const pending = new Map();
  let next = 1;
  const add = kind => (callback, ms) => {
    const id = next++;
    pending.set(id, { kind, callback, ms });
    return id;
  };
  const remove = id => {
    pending.delete(id);
  };
  return {
    globals: {
      setTimeout: add('timeout'),
      clearTimeout: remove,
      setInterval: add('interval'),
      clearInterval: remove,
    },
    list: () => [...pending.values()].map(({ kind, ms }) => `${kind} ${ms}`),
    /** Runs each pending callback once, as the clock would; a timeout is then gone. */
    fire() {
      for (const [id, timer] of [...pending]) {
        if (timer.kind === 'timeout') pending.delete(id);
        timer.callback();
      }
    },
  };
}

/** Requests answered in order by promises the scenario settles; `route` is a router reply. */
function heldReplies() {
  const answers = [];
  const route = () => {
    const held = deferred();
    answers.push(held);
    return held.promise;
  };
  return { answers, route };
}

/**
 * Runs `body` with Node's unhandled-rejection listeners (node:test's among them) set aside, and
 * hands it the reasons that went unhandled meanwhile.
 */
async function collectUnhandledRejections(body) {
  const seen = [];
  const saved = process.listeners('unhandledRejection');
  const listener = reason => seen.push(reason);
  process.removeAllListeners('unhandledRejection');
  process.on('unhandledRejection', listener);
  try {
    await body(seen);
  } finally {
    process.off('unhandledRejection', listener);
    for (const handler of saved) process.on('unhandledRejection', handler);
  }
  return seen;
}
const posts = (requests, url) =>
  requests.filter(item => item.url === url && item.method === 'POST');
const unbound = () => assert.fail('the unbound global fetch was used');

describe("Feature: index.html loads the unit's scripts as deferred same-origin files", () => {
  it(
    'Scenario: Given index.html, when its scripts are read, then the profile script comes first ' +
      'and the twelve page scripts keep their relative order',
    () => {
      const sources = [...publicSource('index.html').matchAll(/<script\b([^>]*)><\/script>/g)].map(
        match => match[1],
      );
      const order = sources.map(attributes => /src="([^"]+)"/.exec(attributes)?.[1]);
      const UNIT = [
        '/operations-shared.js',
        '/sources-page.js',
        '/runtime-request.js',
        '/runtime-scan.js',
        '/operations.js',
        '/review-source.js',
        '/aws-parameters.js',
        '/codex-login.js',
        '/scan-import.js',
        '/scanners.js',
        '/security-platform.js',
        '/two-shell.js',
      ];
      assert.deepEqual(
        order.filter(src => UNIT.includes(src)),
        UNIT,
      );
      const profile = order.indexOf('/web-profile.js');
      assert.ok(profile >= 0 && UNIT.every(src => order.indexOf(src) > profile));
      for (const src of UNIT) {
        const attributes = sources[order.indexOf(src)];
        assert.match(attributes, /\sdefer\b/, src);
        assert.equal(order.filter(item => item === src).length, 1, src);
      }
    },
  );
});

describe('Feature: the in-page repository picker uses the hardened transport', () => {
  it(
    'Scenario: Given a profile-bound fetch, when the picker lists connections, then the request ' +
      'is no-store, same-origin, refuses redirects and sends no referrer',
    async () => {
      const { requests, fetch } = recorder(router([['/api/scm/connections', response([])]]));
      const document = createDocument();
      const root = document.createElement('section');
      root.id = 'review-source';
      root.dataset.reviewSource = 'multiple';
      document.body.append(root);
      loadWithKernel('review-source.js', {
        document,
        window: { ThreatlintProfile: { fetch }, localStorage: null },
        fetch: unbound,
        CustomEvent: DetailEvent,
        URLSearchParams,
        ...fakeTimers(),
      });
      const detail = { initialized: true, targets: [], workspaces: [] };
      document.dispatchEvent(new DetailEvent('threatlint:context', { detail }));
      await settle(4);
      assert.deepEqual(
        requests.map(request => request.url),
        ['/api/scm/connections'],
      );
      assert.deepEqual(plain({ ...requests[0].init, signal: undefined }), {
        method: 'GET',
        cache: 'no-store',
        credentials: 'same-origin',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
        headers: { Accept: 'application/json' },
      });
    },
  );
});

/** Mounts the real picker over two accounts; `route` answers repository and branch requests. */
async function openPicker(route) {
  const accounts = [
    { id: 'c1', provider: 'github', account: 'acme' },
    { id: 'c2', provider: 'gitlab', account: 'other' },
  ];
  const { requests, fetch } = recorder(
    router([['/api/scm/connections', response(accounts)], ...route]),
  );
  const document = createDocument();
  const root = document.createElement('section');
  root.id = 'review-source';
  root.dataset.reviewSource = 'multiple';
  document.body.append(root);
  loadWithKernel('review-source.js', {
    document,
    window: { localStorage: null },
    fetch,
    CustomEvent: DetailEvent,
    URLSearchParams,
    ...fakeTimers(),
  });
  const detail = { initialized: true, targets: [], workspaces: [] };
  document.dispatchEvent(new DetailEvent('threatlint:context', { detail }));
  root.querySelector('.review-source-toggle').click();
  await settle(4);
  const [repositoryList, branchList] = root.querySelectorAll('.review-source-list');
  const labels = list => list.querySelectorAll('strong').map(label => label.textContent);
  const choose = label => {
    const row = repositoryList.children.find(
      item => item.querySelector('strong').textContent === label,
    );
    const input = row.querySelector('input');
    input.checked = true;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const source = value => {
    const select = root.querySelector('.review-source-connection');
    select.value = value;
    select.dispatchEvent(new Event('change'));
  };
  return {
    root,
    requests,
    repositories: () => labels(repositoryList),
    branches: () => labels(branchList),
    choose,
    source,
  };
}

describe('Feature: the in-page repository picker keeps only the latest answer', () => {
  it(
    'Scenario: Given a slow repository list for the first account, when another account is ' +
      "chosen and the first answer arrives late, then only the second account's list is shown",
    async () => {
      const slow = deferred();
      const picker = await openPicker([
        [/\/c1\/repositories\?/, () => slow.promise],
        [/\/c2\/repositories\?/, response({ repositories: [{ id: 'r2', name: 'fresh' }] })],
      ]);
      assert.ok(picker.requests.some(request => request.url.includes('/c1/repositories?')));
      picker.source('connection:c2');
      await settle(4);
      assert.deepEqual(picker.repositories(), ['fresh']);
      slow.resolve(response({ repositories: [{ id: 'r1', name: 'stale' }] }));
      await settle(4);
      assert.deepEqual(picker.repositories(), ['fresh']);
    },
  );

  it(
    'Scenario: Given a slow branch list for one repository, when another repository is chosen ' +
      "and the first answer arrives late, then only the second repository's branches are shown",
    async () => {
      const slow = deferred();
      const repositories = [
        { id: 'r1', name: 'api', defaultBranch: 'main' },
        { id: 'r2', name: 'web', defaultBranch: 'main' },
      ];
      const picker = await openPicker([
        [/\/c1\/repositories\?/, response({ repositories })],
        [/repositoryId=r1/, () => slow.promise],
        [/repositoryId=r2/, response({ branches: [{ name: 'web-main' }] })],
      ]);
      picker.choose('api');
      await settle(2);
      assert.ok(picker.requests.some(request => request.url.includes('repositoryId=r1')));
      picker.choose('web');
      await settle(4);
      assert.deepEqual(picker.branches(), ['web-main']);
      slow.resolve(response({ branches: [{ name: 'api-stale' }] }));
      await settle(4);
      assert.deepEqual(picker.branches(), ['web-main']);
    },
  );

  it(
    'Scenario: Defect, pinned as it is today: Given a branch list in flight, when More ' +
      'repositories is clicked, then the branch answer is discarded, because both lists share ' +
      'one counter',
    async () => {
      const slow = deferred();
      const picker = await openPicker([
        [
          /\/c1\/repositories\?page=1$/,
          response({
            repositories: [{ id: 'r1', name: 'api', defaultBranch: 'main' }],
            hasMore: true,
          }),
        ],
        [/\/c1\/repositories\?page=2$/, response({ repositories: [{ id: 'r2', name: 'web' }] })],
        [/repositoryId=r1/, () => slow.promise],
      ]);
      picker.choose('api');
      await settle(2);
      const more = picker.root
        .querySelectorAll('button')
        .find(item => item.textContent === 'Load more repositories');
      assert.equal(more.hidden, false);
      more.click();
      await settle(4);
      assert.deepEqual(picker.repositories(), ['api', 'web']);
      slow.resolve(response({ branches: [{ name: 'main' }] }));
      await settle(4);
      assert.deepEqual(picker.branches(), []);
    },
  );
});

// --- *-Shell fleet scan

function twoShellPage({ route, profile, sources, timers } = {}) {
  const document = createDocument({ ids: IDS });
  const node = id => document.getElementById(id);
  // The fake DOM has no :not(); filter the one selector two-shell uses the way a browser would.
  const query = document.querySelectorAll.bind(document);
  document.querySelectorAll = selector => {
    const suffix = ':not(:disabled)';
    if (!selector.endsWith(suffix)) return query(selector);
    return query(selector.slice(0, -suffix.length)).filter(element => !element.disabled);
  };
  const radios = {};
  for (const [name, values] of [
    ['twoshell-repo-scope', ['all', 'selected']],
    ['twoshell-branch-scope', ['default', 'all', 'named']],
  ]) {
    for (const [index, value] of values.entries()) {
      const input = document.createElement('input');
      input.type = 'radio';
      input.name = name;
      input.value = value;
      input.checked = index === 0;
      node('twoshell-form').append(input);
      radios[`${name}:${value}`] = input;
    }
  }
  const { requests, fetch } = recorder(route);
  const window = {};
  if (profile) window.ThreatlintProfile = { ...profile, fetch };
  if (sources) window.ThreatlintSources = { activateSaved: sources };
  // two-shell.js orders its polls and pages through poller-pager.js, loaded first as on the page.
  const context = loadPublicScript('poller-pager.js', {
    document,
    window,
    fetch: profile ? unbound : fetch,
    CustomEvent: DetailEvent,
    URLSearchParams,
    location: { hash: '' },
    ...(timers ? timers.globals : fakeTimers()),
  });
  loadPublicScript('two-shell.js', context);
  const pick = (name, value) => {
    for (const [key, input] of Object.entries(radios)) {
      if (key.startsWith(`${name}:`)) input.checked = key === `${name}:${value}`;
    }
    radios[`${name}:${value}`].dispatchEvent(new Event('change'));
  };
  const open = () =>
    document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'twoshell' } }));
  return { document, node, requests, pick, open };
}

describe('Feature: the *-Shell fleet scan', () => {
  it(
    'Scenario: Given a profile that is not ready, when the page opens, then nothing is ' +
      'requested until it is ready and then only the profile-bound fetch is used',
    async () => {
      const ready = deferred();
      const page = twoShellPage({
        profile: { ready: ready.promise },
        route: router([
          ['/api/scm/connections', response([])],
          ['/api/detect-xshell/scans', response([])],
        ]),
      });
      page.open();
      await settle(4);
      assert.deepEqual(page.requests, []);
      ready.resolve();
      await settle(4);
      assert.deepEqual(page.requests.map(request => request.url).sort(), [
        '/api/detect-xshell/scans',
        '/api/scm/connections',
      ]);
    },
  );

  const SAVED = [
    { id: 'c-gh', provider: 'github', label: 'Work GitHub', connected: true },
    {
      id: 'settings:s-gl',
      provider: 'gitlab',
      label: 'Old GitLab',
      connected: false,
      reason: 'token expired',
    },
    { id: 'settings:s-j', provider: 'jira', label: 'Tracker', connected: false },
  ];
  const LIVE = [
    { id: 'c-gh', provider: 'github', account: 'acme' },
    { id: 'c-bb', provider: 'bitbucket-server', account: 'dc' },
    { id: 'c-p4', provider: 'perforce', account: 'p4' },
    { id: 'c-off', provider: 'gitlab', account: 'g', connected: false },
  ];
  const REPOSITORY = 'Acme Org/Api Service';
  function fleetPage(start = response({ id: 'x-1' })) {
    return twoShellPage({
      sources: async () => SAVED,
      route: router([
        ['/api/scm/connections', response(LIVE)],
        ['/api/detect-xshell/scans', request => (request.method === 'POST' ? start : response([]))],
        [
          /c-gh\/repositories\?page=1$/,
          response({ repositories: [{ fullName: REPOSITORY, defaultBranch: 'main' }] }),
        ],
        ['/api/detect-xshell/scans/x-1', response({ status: 'completed', progress: {} })],
      ]),
    });
  }
  async function chooseAndStart(page) {
    page.open();
    await settle(6);
    const settings = { provider: 'openai', model: 'gpt-x', apiKey: 'synthetic-session-key' };
    page.document.dispatchEvent(
      new DetailEvent('threatlint:context', { detail: { ready: true, settings } }),
    );
    page.pick('twoshell-repo-scope', 'selected');
    await settle(4);
    const box = page.node('twoshell-repositories').querySelector('input');
    box.checked = true;
    box.dispatchEvent(new Event('change'));
    page.pick('twoshell-branch-scope', 'named');
    page.node('twoshell-branch-list').value = 'main, release/1.0,';
    page.node('twoshell-branch-list').dispatchEvent(new Event('input'));
    page.node('twoshell-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(6);
  }

  it(
    'Scenario: Given live and saved connections of many providers, when sources load, ' +
      'then only the five SCM providers are offered and unconnected saved ones stay disabled',
    async () => {
      const page = fleetPage();
      page.open();
      await settle(6);
      const inputs = page.node('twoshell-sources').querySelectorAll('input');
      assert.deepEqual(
        inputs.map(input => [input.value, input.disabled]),
        [
          ['c-gh', false],
          ['c-bb', false],
          ['', true],
        ],
      );
      const labels = page
        .node('twoshell-sources')
        .querySelectorAll('strong')
        .map(item => item.textContent);
      assert.deepEqual(labels, ['Work GitHub', 'dc', 'Old GitLab']);
    },
  );

  it(
    'Scenario: Given chosen repositories and branches, when the scan starts, then the body names ' +
      'the raw repository fullName and carries the Settings model fields',
    async () => {
      const page = fleetPage();
      await chooseAndStart(page);
      const [start] = posts(page.requests, '/api/detect-xshell/scans');
      // The whole context.settings object, session key included, is spread into the start request.
      const others = page.requests.filter(request => request !== start);
      assert.equal(
        JSON.stringify(others.map(request => [request.url, request.body])).includes(
          'synthetic-session-key',
        ),
        false,
        'no other request carries the key',
      );
      assert.deepEqual(start.body, {
        connections: [
          { connectionId: 'c-gh', repositories: [REPOSITORY], branches: ['main', 'release/1.0'] },
        ],
        provider: 'openai',
        model: 'gpt-x',
        apiKey: 'synthetic-session-key',
      });
    },
  );

  it(
    "Scenario: Given the runner refuses the scan, when it starts, then the runner's error " +
      'text is shown as an error',
    async () => {
      const refusal = response(
        { error: 'Choose at most 100 repository branches.' },
        { status: 400 },
      );
      const page = fleetPage(refusal);
      await chooseAndStart(page);
      assert.equal(
        page.node('twoshell-status').textContent,
        'Choose at most 100 repository branches.',
      );
      assert.equal(page.node('twoshell-status').classList.contains('error'), true);
    },
  );
});

// --- *-Shell scan polling and the repository picker's pages

const XSHELL_SCAN = '/api/detect-xshell/scans/x-1';
const XSHELL_RUNNING = {
  status: 'running',
  phase: 'collecting',
  progress: { done: 1, total: 4 },
};
const XSHELL_RUNNING_TEXT = 'Collecting lockfiles and build files… 1 of 4 repository branches.';
const XSHELL_COMPLETED = {
  status: 'completed',
  progress: { done: 4, total: 4 },
  summary: { collected: 4, errors: 0 },
  reports: [{ findingCount: 2, topSeverity: 'HIGH', previewUrl: '/preview/x-1' }],
};
const XSHELL_COMPLETED_TEXT =
  "The model's report has 2 findings, highest HIGH. Open the report for upgrade paths.";
const xshellPolls = page => page.requests.filter(request => request.url === XSHELL_SCAN);
const xshellStatus = page => ({
  text: page.node('twoshell-status').textContent,
  busy: page.node('twoshell-status').classList.contains('busy'),
  error: page.node('twoshell-status').classList.contains('error'),
});
const xshellControls = page => ({
  start: page.node('twoshell-start').disabled,
  cancel: page.node('twoshell-cancel').hidden,
});

/** Opens the *-Shell page with one ready source; `list` answers the retained-scans request. */
async function xshellPage({ list = response([]), extra = [] } = {}) {
  const timers = recordingTimers();
  const polls = heldReplies();
  const page = twoShellPage({
    timers,
    route: router([
      ...extra,
      ['/api/scm/connections', response([{ id: 'c-gh', provider: 'github', account: 'acme' }])],
      [
        '/api/detect-xshell/scans',
        request =>
          request.method === 'POST'
            ? response({ id: 'x-1' })
            : typeof list === 'function'
              ? list()
              : list,
      ],
      [XSHELL_SCAN, polls.route],
      [/\/x-1\/cancel$/, response({})],
    ]),
  });
  page.open();
  await settle(6);
  const settings = { provider: 'openai', model: 'gpt-x' };
  page.document.dispatchEvent(
    new DetailEvent('threatlint:context', { detail: { ready: true, settings } }),
  );
  const start = async () => {
    page.node('twoshell-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(4);
  };
  return { page, timers, answers: polls.answers, start };
}

describe('Feature: the *-Shell scan is polled until it ends', () => {
  it(
    'Scenario: Given a started scan, when the start answer arrives, then one poll leaves at ' +
      'once, and only its running answer schedules the next one 1500 ms later',
    async () => {
      const { page, timers, answers, start } = await xshellPage();
      await start();
      assert.equal(xshellPolls(page).length, 1);
      assert.deepEqual(timers.list(), []);
      answers[0].resolve(response(XSHELL_RUNNING));
      await settle(4);
      assert.deepEqual(timers.list(), ['timeout 1500']);
      timers.fire();
      await settle(2);
      assert.equal(xshellPolls(page).length, 2);
    },
  );

  it(
    'Scenario: Given the start answer has arrived, while the first poll is in flight, then ' +
      'Start is disabled, Cancel is shown and the branch list is locked',
    async () => {
      const { page, start } = await xshellPage();
      page.pick('twoshell-branch-scope', 'named');
      page.node('twoshell-branch-list').value = 'main';
      page.node('twoshell-branch-list').dispatchEvent(new Event('input'));
      assert.equal(page.node('twoshell-branch-list').disabled, false);
      await start();
      assert.deepEqual(xshellControls(page), { start: true, cancel: false });
      assert.equal(page.node('twoshell-branch-list').disabled, true);
    },
  );

  it(
    'Scenario: Given a poll answer held for a long time, when time passes, then no second poll ' +
      'is sent while the first is pending',
    async () => {
      const { page, timers, start } = await xshellPage();
      await start();
      timers.fire();
      timers.fire();
      await settle(2);
      assert.equal(xshellPolls(page).length, 1);
    },
  );

  it(
    "Scenario: Given a 'running' answer and then a 'completed' one, when they arrive in turn, " +
      'then the completed state stands with Cancel hidden and Start enabled, and nothing is ' +
      'scheduled',
    async () => {
      const { page, timers, answers, start } = await xshellPage();
      await start();
      answers[0].resolve(response(XSHELL_RUNNING));
      await settle(4);
      assert.deepEqual(xshellControls(page), { start: true, cancel: false });
      timers.fire();
      await settle(2);
      answers[1].resolve(response(XSHELL_COMPLETED));
      await settle(4);
      assert.equal(answers.length, 2);
      assert.deepEqual(xshellStatus(page), {
        text: XSHELL_COMPLETED_TEXT,
        busy: false,
        error: true,
      });
      assert.deepEqual(xshellControls(page), { start: false, cancel: true });
      assert.deepEqual(timers.list(), []);
    },
  );

  it(
    'Scenario: Given a completed answer, when it arrives, then the report text is shown, ' +
      'nothing else is scheduled and Start is enabled again',
    async () => {
      const { page, timers, answers, start } = await xshellPage();
      await start();
      answers[0].resolve(response(XSHELL_COMPLETED));
      await settle(4);
      assert.deepEqual(xshellStatus(page), {
        text: XSHELL_COMPLETED_TEXT,
        busy: false,
        error: true,
      });
      assert.deepEqual(timers.list(), []);
      assert.deepEqual(xshellControls(page), { start: false, cancel: true });
      assert.equal(page.node('twoshell-download-json').disabled, false);
    },
  );

  it(
    'Scenario: Given a poll error, when it arrives, then its text is shown as an error and ' +
      'polling stops',
    async () => {
      const { page, timers, answers, start } = await xshellPage();
      await start();
      answers[0].resolve(response({ error: 'The scan record is gone.' }, { status: 404 }));
      await settle(4);
      assert.deepEqual(xshellStatus(page), {
        text: 'The scan record is gone.',
        busy: false,
        error: true,
      });
      assert.deepEqual(timers.list(), []);
      assert.deepEqual(xshellControls(page), { start: false, cancel: true });
    },
  );

  it(
    "Scenario: Given Cancel was accepted, when the next poll answers 'running', then " +
      "'Cancelling…' is replaced by the running text",
    async () => {
      const { page, timers, answers, start } = await xshellPage();
      await start();
      answers[0].resolve(response(XSHELL_RUNNING));
      await settle(4);
      page.node('twoshell-cancel').click();
      await settle(4);
      assert.equal(posts(page.requests, `${XSHELL_SCAN}/cancel`).length, 1);
      assert.equal(xshellStatus(page).text, 'Cancelling…');
      timers.fire();
      await settle(2);
      answers.at(-1).resolve(response(XSHELL_RUNNING));
      await settle(4);
      assert.deepEqual(xshellStatus(page), { text: XSHELL_RUNNING_TEXT, busy: true, error: false });
    },
  );

  it(
    'Scenario: Given the latest retained scan is running, when the view opens, then it is ' +
      'polled at once, Cancel is shown, and a running answer schedules the next poll 1500 ms later',
    async () => {
      const { page, timers, answers } = await xshellPage({
        list: response([{ id: 'x-1', status: 'running' }]),
      });
      assert.equal(xshellPolls(page).length, 1);
      assert.deepEqual(timers.list(), []);
      assert.equal(page.node('twoshell-cancel').hidden, false);
      answers[0].resolve(response(XSHELL_RUNNING));
      await settle(4);
      assert.deepEqual(timers.list(), ['timeout 1500']);
    },
  );

  it(
    'Scenario: Given the latest retained scan has completed, when the view opens, then exactly ' +
      'one poll is sent and nothing is scheduled',
    async () => {
      const { page, timers, answers } = await xshellPage({
        list: response([{ id: 'x-1', status: 'completed' }]),
      });
      answers[0].resolve(response(XSHELL_COMPLETED));
      await settle(4);
      assert.equal(xshellPolls(page).length, 1);
      assert.deepEqual(timers.list(), []);
      assert.equal(xshellStatus(page).text, XSHELL_COMPLETED_TEXT);
    },
  );

  it(
    'Scenario: Given a scan started while the retained list was loading, when the list ' +
      'arrives, then the retained scan is not followed',
    async () => {
      const held = deferred();
      const { page, answers, start } = await xshellPage({ list: () => held.promise });
      await start();
      held.resolve(response([{ id: 'x-old', status: 'running' }]));
      await settle(4);
      assert.equal(page.requests.filter(request => request.url.includes('x-old')).length, 0);
      answers[0].resolve(response(XSHELL_RUNNING));
      await settle(4);
      assert.equal(xshellStatus(page).text, XSHELL_RUNNING_TEXT);
    },
  );
});

// The class each result row gets from its status, by the status the answer carries. The server
// sends only collected, not-applicable and error (web/lib/two-shell-fleet.cjs STATUSES).
const XSHELL_ROW_CLASSES = {
  collected: 'two-shell-row status-collected',
  error: 'two-shell-row status-error',
  'not-applicable': 'two-shell-row status-not-applicable',
  // Any other status, an inherited property name included, names no class.
  'collected hidden': 'two-shell-row',
  constructor: 'two-shell-row',
};

describe('Feature: a *-Shell result row takes its class from its status', () => {
  it(
    'Scenario: Given a completed answer whose results carry each status of ' +
      'XSHELL_ROW_CLASSES, when it arrives, then each row has exactly the class the table ' +
      'holds for its status',
    async () => {
      const { page, answers, start } = await xshellPage();
      await start();
      const statuses = Object.keys(XSHELL_ROW_CLASSES);
      const results = statuses.map((status, index) => ({
        provider: 'github',
        repository: `repo-${index}`,
        branch: 'main',
        status,
      }));
      answers[0].resolve(response({ ...XSHELL_COMPLETED, results }));
      await settle(4);
      const rows = page.node('twoshell-rows').children;
      const classes = Object.fromEntries(
        rows.map(row => [statuses[Number(/repo-(\d+)/.exec(row.textContent)[1])], row.className]),
      );
      assert.deepEqual(classes, XSHELL_ROW_CLASSES);
    },
  );
});

/** The *-Shell picker over two sources, with their repository pages answered by `extra`. */
async function xshellPicker(extra) {
  const page = twoShellPage({
    route: router([
      ...extra,
      [
        '/api/scm/connections',
        response([
          { id: 'c-a', provider: 'github', account: 'alpha' },
          { id: 'c-b', provider: 'gitlab', account: 'beta' },
        ]),
      ],
      [
        '/api/detect-xshell/scans',
        request => (request.method === 'POST' ? response({ id: 'x-1' }) : response([])),
      ],
      [XSHELL_SCAN, response(XSHELL_RUNNING)],
    ]),
  });
  page.open();
  await settle(6);
  page.pick('twoshell-repo-scope', 'selected');
  await settle(4);
  const source = value => {
    page.node('twoshell-picker-source').value = value;
    page.node('twoshell-picker-source').dispatchEvent(new Event('change'));
  };
  const listed = () =>
    page
      .node('twoshell-repositories')
      .querySelectorAll('strong')
      .map(item => item.textContent);
  const asked = () =>
    page.requests
      .filter(request => request.url.includes('/repositories?'))
      .map(request => request.url.replace('/api/scm/connections/', ''));
  return { page, source, listed, asked };
}
const repositories = (...names) =>
  response({ repositories: names.map(fullName => ({ fullName })), hasMore: true });

describe("Feature: the *-Shell picker's repository pages", () => {
  it(
    "Scenario: Given a slow page for source A, when source B is chosen and A's page arrives " +
      "late, then it is dropped, B's repositories stay listed and a box ticked there is sent " +
      "under B's connection",
    async () => {
      const slow = deferred();
      const picker = await xshellPicker([
        [/c-a\/repositories\?page=1$/, () => slow.promise],
        [/c-b\/repositories\?page=1$/, repositories('beta/one')],
      ]);
      picker.source('c-b');
      await settle(4);
      assert.deepEqual(picker.listed(), ['beta/one']);
      slow.resolve(repositories('alpha/secret'));
      await settle(4);
      assert.equal(picker.page.node('twoshell-picker-source').value, 'c-b');
      assert.deepEqual(picker.listed(), ['beta/one']);
      const box = picker.page.node('twoshell-repositories').querySelector('input');
      box.checked = true;
      box.dispatchEvent(new Event('change'));
      picker.page.document.dispatchEvent(
        new DetailEvent('threatlint:context', {
          detail: { ready: true, settings: { provider: 'openai', model: 'gpt-x' } },
        }),
      );
      picker.page.node('twoshell-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(4);
      const [scan] = posts(picker.page.requests, '/api/detect-xshell/scans');
      assert.deepEqual(
        scan.body.connections.map(item => [item.connectionId, item.repositories]),
        [['c-b', ['beta/one']]],
      );
    },
  );

  it(
    'Scenario: Given page 2 fails, when More is clicked again, then page 2 is requested ' +
      'again; and a search asks for page 1',
    async () => {
      const picker = await xshellPicker([
        [/c-a\/repositories\?page=1$/, repositories('alpha/one')],
        [/c-a\/repositories\?page=2$/, response({ error: 'Rate limited.' }, { status: 429 })],
        [/c-a\/repositories\?page=1&search=api$/, repositories('alpha/api')],
      ]);
      picker.page.node('twoshell-more').click();
      await settle(4);
      assert.deepEqual(picker.listed(), []);
      assert.equal(picker.page.node('twoshell-repositories').textContent, 'Rate limited.');
      picker.page.node('twoshell-more').click();
      await settle(4);
      picker.page.node('twoshell-search').value = 'api';
      picker.page.node('twoshell-search-button').click();
      await settle(4);
      assert.deepEqual(picker.asked(), [
        'c-a/repositories?page=1',
        'c-a/repositories?page=2',
        'c-a/repositories?page=2',
        'c-a/repositories?page=1&search=api',
      ]);
      assert.deepEqual(picker.listed(), ['alpha/api']);
    },
  );

  it(
    'Scenario: Given a second page, when More is double-clicked, then page 2 is requested ' +
      'twice and only the second answer is appended',
    async () => {
      const picker = await xshellPicker([
        [/c-a\/repositories\?page=1$/, repositories('alpha/one')],
        [/c-a\/repositories\?page=2$/, repositories('alpha/two')],
        [/c-a\/repositories\?page=3$/, repositories('alpha/three')],
      ]);
      picker.page.node('twoshell-more').click();
      picker.page.node('twoshell-more').click();
      await settle(4);
      assert.deepEqual(picker.asked(), [
        'c-a/repositories?page=1',
        'c-a/repositories?page=2',
        'c-a/repositories?page=2',
      ]);
      assert.deepEqual(picker.listed(), ['alpha/one', 'alpha/two']);
    },
  );

  it(
    "Scenario: Given source A's list has more, when source B is chosen, then More is hidden " +
      "during B's first load and a click on it sends nothing",
    async () => {
      const picker = await xshellPicker([
        [/c-a\/repositories\?page=1$/, repositories('alpha/one')],
        [/c-b\/repositories\?page=1$/, () => deferred().promise],
        [/c-b\/repositories\?page=2$/, repositories('beta/two')],
      ]);
      assert.equal(picker.page.node('twoshell-more').hidden, false);
      picker.source('c-b');
      await settle(2);
      assert.equal(picker.page.node('twoshell-more').hidden, true);
      picker.page.node('twoshell-more').dispatchEvent(new Event('click'));
      await settle(4);
      assert.deepEqual(picker.asked(), ['c-a/repositories?page=1', 'c-b/repositories?page=1']);
    },
  );
});

/** Unticks the *-Shell source `id` in the source list, as a click on its box does. */
function untickSource(page, id) {
  const box = page.document
    .querySelectorAll('#twoshell-sources input[type=checkbox]')
    .find(input => input.value === id);
  box.checked = false;
  box.dispatchEvent(new Event('change'));
}

/**
 * Gives a fake select the browser's value rule, which the fake DOM models only on insert: the
 * value is the chosen option's while that option is there, else the first option's, and '' when
 * the select holds no option.
 */
function browserSelect(select) {
  let chosen = select.value;
  Object.defineProperty(select, 'value', {
    configurable: true,
    get: () =>
      select.children.some(option => option.value === chosen)
        ? chosen
        : (select.children[0]?.value ?? ''),
    set: value => {
      chosen = String(value);
    },
  });
}

describe('Feature: the *-Shell picker lists nothing once its last ticked source is unticked', () => {
  it(
    "Scenario: Given source A's first page still loading in the shown picker, when B and then " +
      "A are unticked and A's page arrives, then the page is dropped, the list is empty and " +
      'More is hidden',
    async () => {
      const slow = deferred();
      const picker = await xshellPicker([[/c-a\/repositories\?page=1$/, () => slow.promise]]);
      browserSelect(picker.page.node('twoshell-picker-source'));
      const list = picker.page.node('twoshell-repositories');
      assert.equal(list.textContent, 'Loading repositories…');
      untickSource(picker.page, 'c-b');
      untickSource(picker.page, 'c-a');
      await settle(2);
      slow.resolve(repositories('alpha/one'));
      await settle(4);
      assert.equal(picker.page.node('twoshell-picker').hidden, false);
      assert.equal(picker.page.node('twoshell-picker-source').value, '');
      assert.deepEqual(list.children, []);
      assert.equal(picker.page.node('twoshell-more').hidden, true);
      assert.deepEqual(picker.asked(), ['c-a/repositories?page=1']);
    },
  );

  it(
    "Scenario: Given source A's repositories listed in the shown picker, when B and then A are " +
      'unticked, then the list is emptied, More is hidden and nothing is requested',
    async () => {
      const picker = await xshellPicker([
        [/c-a\/repositories\?page=1$/, repositories('alpha/one')],
      ]);
      browserSelect(picker.page.node('twoshell-picker-source'));
      assert.deepEqual(picker.listed(), ['alpha/one']);
      untickSource(picker.page, 'c-b');
      untickSource(picker.page, 'c-a');
      await settle(4);
      assert.equal(picker.page.node('twoshell-picker-source').value, '');
      assert.deepEqual(picker.page.node('twoshell-repositories').children, []);
      assert.equal(picker.page.node('twoshell-more').hidden, true);
      assert.deepEqual(picker.asked(), ['c-a/repositories?page=1']);
    },
  );

  it(
    "Scenario: Given A's repositories listed and the picker hidden (all repositories), when B " +
      'and then A are unticked, then the hidden list is left as it was',
    async () => {
      const picker = await xshellPicker([
        [/c-a\/repositories\?page=1$/, repositories('alpha/one')],
      ]);
      browserSelect(picker.page.node('twoshell-picker-source'));
      picker.page.pick('twoshell-repo-scope', 'all');
      await settle(2);
      assert.equal(picker.page.node('twoshell-picker').hidden, true);
      untickSource(picker.page, 'c-b');
      untickSource(picker.page, 'c-a');
      await settle(4);
      assert.deepEqual(picker.listed(), ['alpha/one']);
      assert.deepEqual(picker.asked(), ['c-a/repositories?page=1']);
    },
  );
});

// --- AWS parameters

function awsPage(
  ready,
  hash,
  { route, timers, settings = { available: false, state: 'idle' } } = {},
) {
  const document = createDocument({ ids: IDS });
  const { requests, fetch } = recorder(
    route || router([['/api/aws/settings', response(settings)]]),
  );
  const script = loadWithKernel('aws-parameters.js', {
    document,
    window: { ThreatlintProfile: { ready, fetch } },
    fetch: unbound,
    URL,
    CustomEvent: DetailEvent,
    location: { hash },
    ...(timers ? timers.globals : fakeTimers()),
  });
  const view = () =>
    document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'settings' } }));
  return { document, requests, script, view, node: id => document.getElementById(id) };
}

describe('Feature: AWS parameter loading waits for the profile', () => {
  it(
    'Scenario: Given a pending profile and the Settings view, when the profile becomes ready, ' +
      'then the settings are read once through the profile-bound fetch',
    async () => {
      const ready = deferred();
      const page = awsPage(ready.promise, '#settings');
      page.view();
      await settle(4);
      assert.deepEqual(page.requests, [], 'nothing is requested before the profile is ready');
      ready.resolve();
      await settle(4);
      assert.deepEqual(
        page.requests.map(request => [request.method, request.url]),
        [['GET', '/api/aws/settings']],
      );
      assert.equal(
        page.node('aws-error').textContent,
        'Use Threatlint Desktop for local AWS browser sign-in.',
      );
    },
  );

  it(
    'Scenario: Given a profile whose readiness fails, when Settings is opened, ' +
      'then the AWS section never requests anything',
    async () => {
      const ready = deferred();
      const page = awsPage(ready.promise, '#settings');
      ready.reject(new Error('identity unavailable'));
      await settle(4);
      page.view();
      await settle(4);
      assert.deepEqual(page.requests, []);
    },
  );
});

describe('Feature: AWS sign-in polls its state', () => {
  it(
    "Scenario: Defect, pinned as it is today: Given a parameter load, when the local 'loading' " +
      'state is shown, then a GET /api/aws/login is scheduled 1500 ms out while the load POST ' +
      'is still in flight',
    async () => {
      const timers = recordingTimers();
      const load = deferred();
      const settings = {
        available: true,
        cliAvailable: true,
        state: 'idle',
        settings: { profile: 'dev', region: 'eu-west-1', autoLoad: false, parameters: {} },
        fields: [],
      };
      const page = awsPage(Promise.resolve(), '#settings', {
        timers,
        route: router([
          ['/api/aws/settings', response(settings)],
          ['/api/aws/parameters/load', () => load.promise],
          ['/api/aws/login', response({ state: 'idle', message: '' })],
        ]),
      });
      await settle(4);
      assert.equal(page.node('aws-load').disabled, false);
      page.node('aws-load').click();
      await settle(4);
      assert.deepEqual(
        page.requests.map(request => [request.method, request.url]),
        [
          ['GET', '/api/aws/settings'],
          ['PUT', '/api/aws/settings'],
          ['POST', '/api/aws/parameters/load'],
        ],
      );
      assert.deepEqual(timers.list(), ['timeout 1500']);
      timers.fire();
      await settle(2);
      assert.deepEqual(page.requests.at(-1).url, '/api/aws/login');
      assert.equal(page.requests.at(-1).method, 'GET');
    },
  );
});

describe('Feature: the manual AWS sign-in link shows the verification URL', () => {
  async function signIn(verificationUrl) {
    const settings = {
      available: false,
      state: 'idle',
      ...(verificationUrl && { verificationUrl }),
    };
    const page = awsPage(Promise.resolve(), '#settings', { settings });
    page.view();
    await settle(6);
    return {
      shown: !page.node('aws-manual-sign-in').hidden,
      link: page.node('aws-verification-url'),
    };
  }

  it(
    'Scenario: Given a status with an AWS device verification URL, when it renders, then the ' +
      'manual sign-in shows and links that URL',
    async () => {
      const url = 'https://acme.awsapps.com/start/#/device?user_code=ABCD-EFGH';
      const { shown, link } = await signIn(url);
      assert.equal(shown, true);
      assert.equal(link.getAttribute('href'), url);
    },
  );

  it(
    'Scenario: Given a status with no verification URL, when it renders, then the manual ' +
      'sign-in is hidden and the link has no href',
    async () => {
      const { shown, link } = await signIn('');
      assert.equal(shown, false);
      assert.equal(link.hasAttribute('href'), false);
    },
  );

  it(
    'Scenario: Given a status whose verification URL is javascript:alert(1), when it renders, ' +
      'then the manual sign-in is hidden and the link has no href',
    async () => {
      const { shown, link } = await signIn('javascript:alert(1)');
      assert.equal(shown, false);
      assert.equal(link.hasAttribute('href'), false);
    },
  );

  it(
    'Scenario: Given every row of the hostile-URL table as the verification URL, when it ' +
      'renders, then the manual sign-in shows exactly for the rows the https column accepts, ' +
      'linking that normalized href, and is hidden with no href otherwise',
    async () => {
      for (const row of rowsFor('https')) {
        const { shown, link } = await signIn(row.value);
        assert.equal(shown, Boolean(row.https), row.name);
        assert.equal(link.getAttribute('href'), row.https || null, row.name);
      }
    },
  );
});

// --- Codex sign-in

const CODEX_URL = 'https://auth.openai.com/codex/device';
const CODEX_WAITING = {
  state: 'awaiting_sign_in',
  message: 'Open the sign-in page…',
  verificationUrl: CODEX_URL,
  userCode: 'ABCD-EFGH',
};

function codexPage(ready, { route, timers, confirm = () => false, hash = '#settings' } = {}) {
  const document = createDocument({ ids: IDS });
  const { requests, fetch } = recorder(
    route || router([['/api/codex/login', response({ state: 'idle', message: '' })]]),
  );
  const ended = [];
  document.addEventListener('threatlint:codex-login', event => ended.push(event.detail.state));
  const confirmations = [];
  loadWithKernel('codex-login.js', {
    document,
    window: {
      ThreatlintProfile: { ready, fetch },
      confirm: message => {
        confirmations.push(message);
        return confirm(message);
      },
    },
    fetch: unbound,
    URL,
    CustomEvent: DetailEvent,
    location: { hash },
    ...(timers ? timers.globals : fakeTimers()),
  });
  return {
    document,
    requests,
    ended,
    confirmations,
    calls: () => requests.map(request => [request.method, request.url]),
    node: id => document.getElementById(id),
  };
}

/** Answers GET /api/codex/login with each view in turn, the last one repeating. */
function codexViews(...views) {
  return router([
    [
      '/api/codex/login',
      request =>
        request.method === 'GET' ? response(views.length > 1 ? views.shift() : views[0]) : null,
    ],
  ]);
}

describe('Feature: the Codex sign-in waits for the profile', () => {
  it(
    'Scenario: Given a profile whose readiness fails, when Settings is opened, ' +
      'then the Codex sign-in never requests anything',
    async () => {
      const ready = deferred();
      const page = codexPage(ready.promise);
      ready.reject(new Error('identity unavailable'));
      await settle(4);
      page.document.dispatchEvent(
        new DetailEvent('threatlint:view', { detail: { view: 'settings' } }),
      );
      await settle(4);
      assert.deepEqual(page.requests, []);
    },
  );
});

describe('Feature: a waiting Codex sign-in shows the checked address and code and polls', () => {
  it(
    'Scenario: Given a sign-in waiting for approval, when it renders, then the address is linked, ' +
      'the code is text, and GET /api/codex/login is polled 1500 ms out',
    async () => {
      const timers = recordingTimers();
      const page = codexPage(Promise.resolve(), { timers, route: codexViews(CODEX_WAITING) });
      await settle(6);
      assert.equal(page.node('codex-device').hidden, false);
      assert.equal(page.node('codex-verification-url').getAttribute('href'), CODEX_URL);
      assert.equal(page.node('codex-user-code').textContent, 'ABCD-EFGH');
      assert.equal(page.node('codex-sign-in').disabled, true);
      assert.equal(page.node('codex-sign-in-cancel').hidden, false);
      assert.deepEqual(timers.list(), ['timeout 1500']);
      timers.fire();
      await settle(4);
      assert.deepEqual(page.calls(), [
        ['GET', '/api/codex/login'],
        ['GET', '/api/codex/login'],
      ]);
    },
  );

  it(
    'Scenario: Given a waiting view whose address fails the kernel check, when it renders, ' +
      'then the code block is hidden, the link has no href and no code is shown',
    async () => {
      for (const verificationUrl of [
        'javascript:alert(1)',
        'http://auth.openai.com/codex/device',
      ]) {
        const page = codexPage(Promise.resolve(), {
          route: codexViews({ ...CODEX_WAITING, verificationUrl }),
        });
        await settle(6);
        assert.equal(page.node('codex-device').hidden, true, verificationUrl);
        assert.equal(page.node('codex-verification-url').hasAttribute('href'), false);
        assert.equal(page.node('codex-user-code').textContent, '');
      }
    },
  );

  for (const [state, extra] of [
    ['ready', { source: 'Codex login (ChatGPT)' }],
    ['failed', { reason: 'denied' }],
    ['cancelled', {}],
  ])
    it(
      `Scenario: Given a waiting sign-in, when the next poll answers ${state}, then ` +
        'threatlint:codex-login is dispatched once and polling stops',
      async () => {
        const timers = recordingTimers();
        const page = codexPage(Promise.resolve(), {
          timers,
          route: codexViews(CODEX_WAITING, { state, message: `Codex ${state}.`, ...extra }),
        });
        await settle(6);
        timers.fire();
        await settle(6);
        assert.deepEqual(page.ended, [state]);
        assert.deepEqual(timers.list(), []);
        assert.equal(page.node('codex-device').hidden, true);
        assert.equal(page.node('codex-verification-url').hasAttribute('href'), false);
        assert.equal(
          page.node('codex-login-error').textContent,
          state === 'failed' ? 'Codex failed.' : '',
        );
        page.document.dispatchEvent(
          new DetailEvent('threatlint:view', { detail: { view: 'settings' } }),
        );
        await settle(4);
        assert.deepEqual(page.ended, [state]);
      },
    );

  for (const [failure, reply] of [
    [
      'a gateway 502 with an HTML body',
      () => ({ ok: false, status: 502, json: async () => JSON.parse('<html>') }),
    ],
    ['a dropped fetch', () => Promise.reject(new Error('Failed to fetch'))],
  ])
    it(
      `Scenario: Given a waiting sign-in, when one poll fails with ${failure}, then polling ` +
        'continues and the later ready answer dispatches threatlint:codex-login once',
      async () => {
        const timers = recordingTimers();
        const views = [CODEX_WAITING, reply, { state: 'ready', message: 'Codex ready.' }];
        const page = codexPage(Promise.resolve(), {
          timers,
          route: router([
            [
              '/api/codex/login',
              () => {
                const next = views.length > 1 ? views.shift() : views[0];
                return typeof next === 'function' ? next() : response(next);
              },
            ],
          ]),
        });
        await settle(6);
        timers.fire();
        await settle(6);
        assert.notEqual(page.node('codex-login-error').textContent, '');
        assert.deepEqual(timers.list(), ['timeout 1500']);
        assert.deepEqual(page.ended, []);
        timers.fire();
        await settle(6);
        assert.deepEqual(page.ended, ['ready']);
        assert.deepEqual(timers.list(), []);
        assert.equal(page.node('codex-login-status').textContent, 'Codex ready.');
      },
    );
});

describe('Feature: replacing a Codex login and cancelling a sign-in are explicit', () => {
  const SIGNED_IN = {
    error:
      'Codex is already signed in. Signing in again signs out the current Codex login first. Continue?',
    code: 'codex_signed_in',
  };
  const route = () =>
    router([
      [
        '/api/codex/login',
        request =>
          request.method === 'GET'
            ? response({ state: 'idle', message: '' })
            : request.method === 'DELETE'
              ? response({ state: 'cancelled', message: 'Codex sign-in cancelled.' })
              : request.body.replace === true
                ? response({ state: 'starting', message: 'Asking Codex for a sign-in code…' })
                : response(SIGNED_IN, { status: 409 }),
      ],
    ]);

  for (const accepted of [false, true])
    it(
      `Scenario: Given Codex is already signed in, when the confirmation is ${accepted ? 'accepted' : 'declined'}, ` +
        `then ${accepted ? 'a start with replace is sent' : 'nothing more is sent'}`,
      async () => {
        const page = codexPage(Promise.resolve(), { route: route(), confirm: () => accepted });
        await settle(4);
        page.node('codex-sign-in').click();
        await settle(8);
        assert.deepEqual(page.confirmations, [SIGNED_IN.error]);
        assert.deepEqual(
          page.requests.filter(request => request.method === 'POST').map(request => request.body),
          accepted ? [{}, { replace: true }] : [{}],
        );
        assert.equal(page.node('codex-sign-in').disabled, accepted);
      },
    );

  it(
    'Scenario: Given a waiting sign-in, when Cancel sign-in is pressed, then DELETE is sent, ' +
      'threatlint:codex-login is dispatched once and polling stops',
    async () => {
      const timers = recordingTimers();
      const page = codexPage(Promise.resolve(), {
        timers,
        route: router([
          [
            '/api/codex/login',
            request =>
              request.method === 'DELETE'
                ? response({ state: 'cancelled', message: 'Codex sign-in cancelled.' })
                : response(CODEX_WAITING),
          ],
        ]),
      });
      await settle(6);
      assert.deepEqual(timers.list(), ['timeout 1500']);
      page.node('codex-sign-in-cancel').click();
      await settle(6);
      assert.deepEqual(page.calls().at(-1), ['DELETE', '/api/codex/login']);
      assert.equal(page.node('codex-login-status').textContent, 'Codex sign-in cancelled.');
      assert.deepEqual(page.ended, ['cancelled']);
      assert.deepEqual(timers.list(), []);
    },
  );

  it(
    'Scenario: Given a waiting sign-in, when the Cancel request fails, then the error is shown ' +
      'and polling resumes so the real state is picked up',
    async () => {
      const timers = recordingTimers();
      const page = codexPage(Promise.resolve(), {
        timers,
        route: router([
          [
            '/api/codex/login',
            request =>
              request.method === 'DELETE'
                ? response({ error: 'Your Workbench is unavailable' }, { status: 502 })
                : response(CODEX_WAITING),
          ],
        ]),
      });
      await settle(6);
      page.node('codex-sign-in-cancel').click();
      await settle(6);
      assert.equal(page.node('codex-login-error').textContent, 'Your Workbench is unavailable');
      assert.deepEqual(timers.list(), ['timeout 1500']);
      assert.deepEqual(page.ended, []);
      timers.fire();
      await settle(6);
      assert.deepEqual(page.calls().at(-1), ['GET', '/api/codex/login']);
    },
  );
});

// --- Security scanner automatic fixes

const SCAN = { id: 'scan-1', status: 'complete', engines: [], coverage: { status: 'complete' } };
const finding = ruleId => ({
  id: 'f1',
  title: 'Debug on',
  severity: 'MEDIUM',
  path: 'settings.py',
  line: 1,
  fixAvailable: true,
  ruleId,
});

function securityPage(ruleId = 'TL-DEBUG-ENABLED') {
  const document = createDocument({ ids: IDS });
  const node = id => document.getElementById(id);
  const scan = { ...SCAN, findings: [finding(ruleId)] };
  const { requests, fetch } = recorder(
    router([
      [/\?sessionId=/, response([])],
      ['/api/security-scanner/scans', response({ id: 'scan-1' })],
      ['/api/security-scanner/scans/scan-1', response(scan)],
      [/\/fixes$/, response({ id: 'plan-1' })],
      [/\/apply$/, response({ scan })],
    ]),
  );
  loadPublicScript('security-platform.js', {
    document,
    window: {},
    fetch,
    CustomEvent: DetailEvent,
    ...fakeTimers(),
  });
  const session = id =>
    document.dispatchEvent(
      new DetailEvent('threatlint:context', {
        detail: { session: { id, repoPath: `/repos/${id}` } },
      }),
    );
  const submit = async () => {
    node('security-scan-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(80);
  };
  return { node, requests, session, submit };
}

describe('Feature: automatic fix authorization is single use and bounded', () => {
  it(
    'Scenario: Given the automatic fix box is ticked, when the same workspace is republished ' +
      'it stays ticked, and when the workspace changes it is cleared',
    async () => {
      const page = securityPage();
      page.session('one');
      await settle(2);
      page.node('security-auto-fix').checked = true;
      page.session('one');
      assert.equal(page.node('security-auto-fix').checked, true);
      page.session('two');
      assert.equal(page.node('security-auto-fix').checked, false);
    },
  );

  it(
    'Scenario: Given a finding that stays fixable after every rescan, when automatic fixes run, ' +
      'then exactly twelve changes are applied and the limit is reported',
    async () => {
      const page = securityPage();
      page.session('one');
      await settle(2);
      page.node('experience-mode').value = 'advanced';
      page.node('security-auto-fix').checked = true;
      await page.submit();
      const applies = page.requests.filter(request => request.url.endsWith('/apply'));
      assert.equal(applies.length, 12);
      for (const { body } of applies) {
        assert.deepEqual(body, {
          policy: {
            autoApply: true,
            rules: ['TL-DEBUG-ENABLED', 'TL-PY-YAML', 'TL-TLS-VERIFY-OFF'],
          },
        });
      }
      assert.equal(
        page.node('security-status').textContent,
        '12 supported source change(s) ' +
          'applied and rescanned. Application tests have not run; review before committing. ' +
          'The 12-change limit was reached.',
      );
    },
  );

  it(
    'Scenario: Given a fixable finding outside the three automatic rules, when automatic fixes ' +
      'run, then no fix is requested',
    async () => {
      const page = securityPage('TL-SQL-INJECTION');
      page.session('one');
      await settle(2);
      page.node('experience-mode').value = 'advanced';
      page.node('security-auto-fix').checked = true;
      await page.submit();
      assert.deepEqual(
        page.requests.filter(request => /\/(fixes|apply)$/.test(request.url)),
        [],
      );
      assert.equal(
        page.node('security-status').textContent,
        'Scan finished. No changes qualified for the automatic fix policy.',
      );
    },
  );

  it(
    'Scenario: Given the box ticked outside advanced mode, when a scan runs, ' +
      'then no fix is requested and the box is cleared',
    async () => {
      const page = securityPage();
      page.session('one');
      await settle(2);
      page.node('experience-mode').value = 'simple';
      page.node('security-auto-fix').checked = true;
      await page.submit();
      assert.equal(page.node('security-auto-fix').checked, false);
      assert.deepEqual(
        page.requests.filter(request => /\/(fixes|apply)$/.test(request.url)),
        [],
      );
    },
  );
});

// --- DefectDojo and SonarQube confirmed posting

function scannersPage(table = [], settings = { model: 'm' }) {
  const document = createDocument({ ids: IDS });
  const node = id => document.getElementById(id);
  for (const tool of ['dojo', 'sonar']) {
    const container = document.createElement('div');
    container.className = 'scanner-review';
    container.dataset.scannerTool = tool;
    document.body.append(container);
    node(`scanimport-post-${tool}`).dataset.scannerPost = tool;
  }
  const saved = { url: 'https://tool.example.test', hasToken: true, path: 'settings.json' };
  const { requests, fetch } = recorder(router([...table, [/\/settings$/, response(saved)]]));
  const window = {
    ThreatlintPlatformControls: {
      batchControls: () => document.createElement('div'),
      batchOptions: () => ({ concurrency: 1 }),
    },
  };
  const timers = recordingTimers();
  const page = loadWithKernel('scanner-run.js', {
    document,
    window,
    fetch,
    CustomEvent: DetailEvent,
    sessionStorage: createStorage(),
    ...timers.globals,
  });
  loadWithKernel('scanners.js', page);
  const socket = new EventTarget();
  socket.readyState = 1;
  socket.sent = [];
  socket.send = value => socket.sent.push(JSON.parse(value));
  // models.review is the shell's display name for the review model, as threatlint:context has it.
  const context = { socket, ready: true, connected: true, settings, models: { review: 'Model M' } };
  document.dispatchEvent(new DetailEvent('threatlint:context', { detail: context }));
  // Each tool's review set, viewed as workbench-review-sets.js mounts it: Post hands the finding
  // to scanners.js, whose confirmed dialog writes it.
  const views = {};
  const view = tool => {
    if (!views[tool]) {
      views[tool] = window.ThreatlintScannerRun.create(null, {
        tool,
        storeKey: `threatlint.fpreview.run.v2.run-${tool}`,
        onPost: post => window.ThreatlintScanners.post(post),
      });
      document.body.append(views[tool].element);
    }
    return views[tool];
  };
  const item = detail =>
    view(detail.tool).handle({
      type: 'scanner_item',
      runId: `run-${detail.tool}`,
      stage: 'reported',
      done: true,
      ...detail,
    });
  const start = tool =>
    node(`${tool}review-form`).dispatchEvent(new Event('submit', { cancelable: true }));
  const reply = detail =>
    document.dispatchEvent(new DetailEvent('threatlint:scanner-set-reply', { detail }));
  const confirm = async () => {
    node('scanner-post-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(4);
  };
  const steps = () => node('scanner-post-steps').children.map(step => step.textContent);
  return { document, node, requests, item, start, reply, confirm, steps, socket, timers };
}

const report = { id: 'rep-1', sessionId: 's1', previewUrl: '/preview/rep-1' };
const writes = requests => requests.filter(request => request.method === 'POST');

describe('Feature: DefectDojo and SonarQube writes are confirmed, one request each', () => {
  it(
    'Scenario: Given a DefectDojo false positive, when Post is opened and confirmed, then the ' +
      'dialog lists the three changes verbatim and one confirmed request is sent',
    async () => {
      const page = scannersPage([
        [
          '/api/scanners/dojo/resolve',
          response({
            lines: ['✓ Attached report', '! Note added'],
          }),
        ],
      ]);
      await settle(2);
      page.item({ tool: 'dojo', reference: '123', disposition: 'FALSE POSITIVE', report });
      page.document.getElementById('scanner-dojo-123').querySelector('[data-post]').click();
      assert.equal(page.node('scanner-post-dialog').open, true);
      assert.deepEqual(page.steps(), [
        'Attach the PDF report to the finding.',
        'Add the note “Closed by Threatlint as a false positive, see attached report.”',
        'Set false_p = true and active = false.',
      ]);
      assert.equal(
        page.node('scanner-post-footer').textContent,
        'Nothing changes in DefectDojo until you confirm.',
      );
      assert.deepEqual(writes(page.requests), [], 'opening the dialog writes nothing');
      await page.confirm();
      assert.deepEqual(
        writes(page.requests).map(request => [request.url, request.body]),
        [['/api/scanners/dojo/resolve', { reportId: 'rep-1', reference: '123', confirm: true }]],
      );
      const card = page.document.getElementById('scanner-dojo-123');
      assert.equal(card.querySelector('[data-post]'), null);
      assert.deepEqual(
        card.querySelector('.avit-outcome').children.map(li => li.textContent),
        ['Attached report', 'Note added'],
      );
    },
  );

  it(
    'Scenario: Given a SonarQube true positive, when an http report location is given, then it ' +
      'is refused and an https one is sent with the confirmed request',
    async () => {
      const page = scannersPage([['/api/scanners/sonar/resolve', response({ lines: [] })]]);
      await settle(2);
      page.item({ tool: 'sonar', reference: 'AYx1', disposition: 'TRUE POSITIVE', report });
      page.document.getElementById('scanner-sonar-AYx1').querySelector('[data-post]').click();
      assert.deepEqual(page.steps(), [
        'Add a comment with a short summary and where the full report lives.',
        'Confirm only an evidence-backed finding when the server offers Confirm. Conservative ' +
          'true positives receive a comment only.',
      ]);
      page.node('scanner-post-url').value = 'http://reports.example.test/r';
      await page.confirm();
      assert.equal(
        page.node('scanner-post-error').textContent,
        'The report location must be an https:// URL.',
      );
      assert.deepEqual(writes(page.requests), []);
      page.node('scanner-post-url').value = 'https://reports.example.test/r';
      await page.confirm();
      assert.deepEqual(
        writes(page.requests).map(request => request.body),
        [
          {
            reportId: 'rep-1',
            reference: 'AYx1',
            confirm: true,
            reportUrl: 'https://reports.example.test/r',
          },
        ],
      );
    },
  );

  it(
    'Scenario: Given a configured tool and a ready model, when a review is started, then one ' +
      'run_scanner_batch message carries a request id, the set name, the references, the model ' +
      'settings, the model name the set shows and the batch options',
    async () => {
      const page = scannersPage();
      await settle(2);
      page.node('dojoreview-references').value = ' 123, DOJO-124 ';
      page.node('dojoreview-label').value = ' Payments sprint ';
      page.start('dojo');
      const [sent] = page.socket.sent;
      assert.match(sent.requestId, /^dojo-[0-9a-z]+-1$/);
      assert.deepEqual(page.socket.sent, [
        {
          action: 'run_scanner_batch',
          requestId: sent.requestId,
          label: 'Payments sprint',
          tool: 'dojo',
          references: '123, DOJO-124',
          model: 'm',
          modelLabel: 'Model M',
          execution: { concurrency: 1 },
        },
      ]);
      assert.equal(page.node('dojoreview-start').disabled, true);
      assert.equal(page.node('dojoreview-start').textContent, 'Starting…');
      assert.deepEqual(writes(page.requests), [], 'a review posts nothing to the tool');
    },
  );

  it(
    'Scenario: Given a started set, when the review-sets list relays its runId, then the form is ' +
      'cleared and free, and a second set starts while the first one runs',
    async () => {
      const page = scannersPage();
      await settle(2);
      page.node('dojoreview-references').value = '123';
      page.node('dojoreview-label').value = 'First';
      page.start('dojo');
      // A second submit while the Workbench has not answered sends nothing more.
      page.start('dojo');
      assert.equal(page.socket.sent.length, 1);
      page.reply({
        requestId: page.socket.sent[0].requestId,
        tool: 'dojo',
        runId: 'r-1',
        message: '',
      });
      assert.equal(page.node('dojoreview-references').value, '');
      assert.equal(page.node('dojoreview-label').value, '');
      assert.equal(page.node('dojoreview-start').disabled, false);
      assert.equal(page.node('dojoreview-start').textContent, 'Start review set');
      assert.deepEqual(page.timers.list(), [], 'the start timeout was cleared');
      page.node('dojoreview-references').value = '124';
      page.start('dojo');
      assert.deepEqual(
        page.socket.sent.map(message => [message.tool, message.references, message.label]),
        [
          ['dojo', '123', 'First'],
          ['dojo', '124', undefined],
        ],
      );
      assert.notEqual(page.socket.sent[1].requestId, page.socket.sent[0].requestId);
    },
  );

  it(
    'Scenario: Given set replies for no pending start, when they arrive, then the form ignores ' +
      'them; the reply to its own start shows why the Workbench refused it',
    async () => {
      const page = scannersPage();
      await settle(2);
      page.node('sonarreview-references').value = 'AYx1';
      page.start('sonar');
      const { requestId } = page.socket.sent[0];
      for (const detail of [
        null,
        { requestId: 7, runId: 'r-1' },
        { requestId: 'dojo-other-1', runId: 'r-1' },
        { requestId: `${requestId} `, runId: 'r-1' },
      ])
        page.reply(detail);
      assert.equal(page.node('sonarreview-start').disabled, true);
      assert.equal(page.node('sonarreview-references').value, 'AYx1');
      page.reply({
        requestId,
        tool: 'sonar',
        runId: null,
        message: 'Four review sets are running. Start this one when a set finishes.',
      });
      assert.equal(
        page.node('sonarreview-error').textContent,
        'Four review sets are running. Start this one when a set finishes.',
      );
      assert.equal(page.node('sonarreview-references').value, 'AYx1', 'kept to start again');
      assert.equal(page.node('sonarreview-start').disabled, false);
    },
  );

  it(
    'Scenario: Given a start the Workbench never answers, when 15 seconds pass, then the form ' +
      'is usable again and says to check Review sets',
    async () => {
      const page = scannersPage();
      await settle(2);
      page.node('dojoreview-references').value = '123';
      page.start('dojo');
      assert.deepEqual(page.timers.list(), ['timeout 15000']);
      page.timers.fire();
      assert.equal(page.node('dojoreview-start').disabled, false);
      assert.equal(
        page.node('dojoreview-error').textContent,
        'The Workbench has not confirmed the new set. If it is not in Review sets, start it again.',
      );
    },
  );

  it('Scenario: Given an ambiguous result, when it is reported, then it offers no Post button', async () => {
    const page = scannersPage();
    await settle(2);
    page.item({ tool: 'dojo', reference: '9', disposition: 'AMBIGUOUS', report });
    const card = page.document.getElementById('scanner-dojo-9');
    assert.equal(card.querySelector('[data-post]'), null);
  });

  it(
    'Scenario: Given a reviewed item with a saved report, when its card is shown, then it ' +
      'offers View findings, which sends threatlint:show-findings with the report id, and no ' +
      'report reader or download link',
    async () => {
      const page = scannersPage();
      const shown = [];
      page.document.addEventListener('threatlint:show-findings', event =>
        shown.push(plain(event.detail)),
      );
      await settle(2);
      page.item({
        tool: 'sonar',
        reference: 'AYx2',
        disposition: 'FALSE POSITIVE',
        report: { ...report, pdfUrl: '/api/report/s1/a/1/pdf', docxUrl: '/api/report/s1/a/1/docx' },
      });
      const actions = page.document
        .getElementById('scanner-sonar-AYx2')
        .querySelector('.avit-actions');
      assert.deepEqual(
        actions.children.map(child => [child.localName, child.textContent]),
        [
          ['button', 'View findings →'],
          ['button', 'Post to SonarQube…'],
        ],
      );
      actions.children[0].click();
      assert.deepEqual(shown, [{ reportId: 'rep-1', section: 'findings' }]);
      assert.deepEqual(writes(page.requests), []);
    },
  );

  it(
    'Scenario: Given a finished import from another tool, when it is posted to DefectDojo, ' +
      'then the dialog explains the combined reference and one confirmed request is sent',
    async () => {
      const page = scannersPage([['/api/scan-import/job-1/scanner', response({ actions: [] })]]);
      await settle(2);
      const job = {
        id: 'job-1',
        status: 'done',
        reportId: 'r',
        title: 'scan.pdf',
        source: 'invicti',
        counts: { total: 3, tp: 1, fp: 2, unverified: 1 },
      };
      page.document.dispatchEvent(new DetailEvent('threatlint:scanimport-job', { detail: job }));
      page.node('scanimport-post-dojo').click();
      assert.equal(
        page.node('scanner-post-summary').textContent,
        'scan.pdf · 3 findings (1 TP / 2 FP; 1 unverified TP)',
      );
      assert.deepEqual(page.steps(), [
        'The verdicts are posted to the DefectDojo reference you enter (several findings on one ' +
          'reference combine conservatively: any true positive wins).',
        'False positives: attach the PDF report to the finding.',
        'False positives: add the note “Closed by Threatlint as a false positive, see attached ' +
          'report.”',
        'False positives: set false_p = true and active = false.',
        'True positives receive the matching note. Conservative true positives remain unverified.',
      ]);
      page.node('scanner-post-reference').value = 'DOJO-12';
      await page.confirm();
      assert.deepEqual(
        writes(page.requests).map(request => [request.url, request.body]),
        [
          [
            '/api/scan-import/job-1/scanner',
            { tool: 'dojo', confirm: true, references: 'DOJO-12' },
          ],
        ],
      );
    },
  );

  it(
    "Scenario: Given the tool refuses the write, when it is confirmed, then the tool's error " +
      'text is shown and the confirm button is usable again',
    async () => {
      const refusal = response(
        { error: 'DefectDojo refused: token lacks write scope' },
        { status: 403 },
      );
      const page = scannersPage([['/api/scanners/dojo/resolve', refusal]]);
      await settle(2);
      page.item({ tool: 'dojo', reference: '123', disposition: 'TRUE POSITIVE', report });
      page.document.getElementById('scanner-dojo-123').querySelector('[data-post]').click();
      await page.confirm();
      assert.equal(
        page.node('scanner-post-error').textContent,
        'DefectDojo refused: token lacks write scope',
      );
      assert.equal(page.node('scanner-post-confirm').disabled, false);
    },
  );

  it(
    'Scenario: Given model settings with a key, when a review runs and a result is posted, then ' +
      'the key travels only in the WebSocket message and in no HTTP request',
    async () => {
      const key = 'synthetic-model-key';
      const page = scannersPage([['/api/scanners/dojo/resolve', response({ lines: [] })]], {
        provider: 'openai',
        model: 'm',
        apiKey: key,
      });
      await settle(2);
      page.node('dojoreview-references').value = '123';
      page.start('dojo');
      page.item({ tool: 'dojo', reference: '123', disposition: 'FALSE POSITIVE', report });
      page.document.getElementById('scanner-dojo-123').querySelector('[data-post]').click();
      await page.confirm();
      assert.equal(page.socket.sent.length, 1);
      assert.equal(page.socket.sent[0].apiKey, key);
      assert.equal(writes(page.requests).length, 1, 'the confirmed write was sent');
      for (const request of page.requests) {
        const leaving = JSON.stringify([request.url, { ...request.init, signal: undefined }]);
        assert.equal(leaving.includes(key), false, request.url);
      }
    },
  );
});

// --- ServiceNow posting from scan import

function scanImportPage(table = [], globals = {}) {
  const document = createDocument({ ids: IDS });
  const node = id => document.getElementById(id);
  const { requests, fetch } = recorder(
    router([...table, ['/api/sessions', response([])], ['/api/scan-import', response([])]]),
  );
  const window = Object.assign(new EventTarget(), {
    ThreatlintPlatformControls: {
      batchControls: () => document.createElement('div'),
      batchOptions: () => ({}),
    },
  });
  // scan-import.js follows a job through poller-pager.js, loaded after the kernel as on the page.
  // URL is the page's own: the kernel's checkedHttpsUrl parses each ServiceNow record link.
  const context = loadWithKernel('poller-pager.js', {
    document,
    window,
    fetch,
    URL,
    CustomEvent: DetailEvent,
    Node: FakeElement,
    ...fakeTimers(),
    ...globals,
  });
  loadWithKernel('scan-import.js', context);
  const post = async ticket => {
    node('scanimport-snow-avit').value = ticket;
    node('scanimport-snow-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(4);
  };
  const steps = () => [
    node('scanimport-snow-attachment').textContent,
    node('scanimport-snow-verdict').textContent,
  ];
  return { document, node, requests, post, steps };
}

const review = { id: 'rep-1', agentId: 'appsec-fp-reviewer', title: 'Finding Review · api' };
const attachReview = (page, detail) =>
  page.document.dispatchEvent(new DetailEvent('threatlint:attach-review-servicenow', { detail }));

describe('Feature: ServiceNow posting from a scan import is confirmed', () => {
  it(
    'Scenario: Given a saved Finding Review, when it is attached to an ISST, then the dialog ' +
      'says attachment only and one confirmed request is sent',
    async () => {
      const reply = response({ actions: ['attached'] });
      const page = scanImportPage([['/api/servicenow/attach-review', reply]]);
      attachReview(page, review);
      assert.equal(page.node('scanimport-snow-dialog').open, true);
      assert.equal(page.node('scanimport-snow-summary').textContent, 'Finding Review · api');
      assert.deepEqual(page.steps(), [
        'Attach the saved review. Uses the PDF when available and Markdown otherwise.',
        'Attachment only.',
      ]);
      await page.post(' isst1234567 ');
      assert.deepEqual(
        posts(page.requests, '/api/servicenow/attach-review').map(item => item.body),
        [{ number: 'ISST1234567', reportId: 'rep-1', confirm: true }],
      );
      assert.equal(
        page.node('scanimport-snow-result').children[0].textContent,
        'Posted to ISST1234567.',
      );
    },
  );

  it(
    'Scenario: Given a posted review whose fix PR was not prepared, when the post returns, then ' +
      'the headline is a warning, not a clean success',
    async () => {
      const detail =
        'Report attached. True positive left open. Fix PR not prepared: Patch does not apply';
      const reply = response({
        ok: true,
        actions: [{ action: 'noted', number: 'AVIT1234567', detail, fixPrWarning: true }],
      });
      const page = scanImportPage([['/api/servicenow/attach-review', reply]]);
      attachReview(page, review);
      await page.post('AVIT1234567');
      const headline = page.node('scanimport-snow-result').children[0];
      assert.equal(headline.textContent, 'Posted to AVIT1234567. Review the warnings below.');
      assert.match(headline.className, /fp-status-warn/);
    },
  );

  it(
    'Scenario: Given Windows and POSIX workspace paths, when the workspace picker is filled, ' +
      'then each option shows the last folder name',
    async () => {
      const sessions = [
        { id: 'w1', repoPath: 'C:\\work\\payments\\' },
        { id: 'w2', repoPath: '/srv/repos/api' },
      ];
      const page = scanImportPage([['/api/sessions', response(sessions)]]);
      await settle(4);
      const options = page.node('scanimport-workspace').children;
      assert.deepEqual(
        options.map(option => [option.value, option.textContent]),
        [
          ['', 'No source context'],
          ['w1', 'payments'],
          ['w2', 'api'],
        ],
      );
    },
  );

  it(
    'Scenario: Given a report from another specialist, when attachment is requested, ' +
      'then no dialog opens',
    () => {
      const page = scanImportPage();
      attachReview(page, { ...review, agentId: 'appsec-code-reviewer' });
      assert.notEqual(page.node('scanimport-snow-dialog').open, true);
    },
  );

  it(
    'Scenario: Given an invalid ticket number, when it is posted, then it is refused ' +
      'without a request',
    async () => {
      const page = scanImportPage();
      attachReview(page, review);
      await page.post('INC0012345');
      assert.equal(
        page.node('scanimport-snow-error').textContent,
        'Invalid ServiceNow ticket ' +
          'number: INC0012345. Use an AVIT or ISST with 7 to 15 digits, or an SCTASK with 7 to 10 ' +
          'digits.',
      );
      assert.deepEqual(
        page.requests.filter(request => request.method === 'POST'),
        [],
      );
    },
  );

  it(
    'Scenario: Given ServiceNow refuses a step of the attachment, when posting, then the ' +
      "server's specific text is shown as sent, with no remedy added, and the confirm button " +
      'is usable again',
    async () => {
      const message =
        'Could not upload the report to ISST1234567: ServiceNow refused the report upload ' +
        '(HTTP 403). Give the integration account create access to attachments on this table.';
      const refusal = response(
        { error: message, code: 'servicenow_upload', step: 'upload-report', record: 'ISST1234567' },
        { status: 502 },
      );
      const page = scanImportPage([['/api/servicenow/attach-review', refusal]]);
      attachReview(page, review);
      await page.post('ISST1234567');
      assert.equal(page.node('scanimport-snow-error').textContent, message);
      assert.equal(page.node('scanimport-snow-result').children.length, 0);
      assert.equal(page.node('scanimport-snow-confirm').disabled, false);
    },
  );

  it(
    'Scenario: Given the import is unknown to the server, when its post is refused with 404, ' +
      'then only the server text is shown and no ticket or access hint is appended',
    async () => {
      const job = { id: 'job-1', status: 'done', reportId: 'rep-9', title: 'scan.pdf', counts: {} };
      const page = scanImportPage([
        ['/api/scan-import/job-1', response(job)],
        [
          '/api/scan-import/job-1/servicenow',
          response({ error: 'Scan import not found' }, { status: 404 }),
        ],
      ]);
      page.document.dispatchEvent(new DetailEvent('threatlint:triage-accepted', { detail: job }));
      await settle(6);
      page.node('scanimport-post').dispatchEvent(new Event('click'));
      await page.post('ISST1234567');
      assert.equal(page.node('scanimport-snow-error').textContent, 'Scan import not found');
    },
  );

  it(
    'Scenario: Given an all-false-positive import with an AVIT, when it is posted, then the ' +
      'dialog says the AVIT closes and one confirmed AVIT request is sent',
    async () => {
      const job = {
        id: 'job-1',
        status: 'done',
        reportId: 'rep-9',
        title: 'scan.pdf',
        avit: 'AVIT1234567',
        counts: { total: 2, tp: 0, fp: 2 },
      };
      const page = scanImportPage([
        ['/api/scan-import/job-1', response(job)],
        ['/api/scan-import/job-1/servicenow', response({ actions: [] })],
      ]);
      page.document.dispatchEvent(new DetailEvent('threatlint:triage-accepted', { detail: job }));
      await settle(6);
      page.node('scanimport-post').dispatchEvent(new Event('click'));
      assert.equal(page.node('scanimport-snow-avit').value, 'AVIT1234567');
      assert.deepEqual(page.steps(), [
        'Attach the PDF report to the AVIT.',
        'Close this AVIT as Closed / False Positive after its evidence is attached.',
      ]);
      await page.post('AVIT1234567');
      assert.deepEqual(
        posts(page.requests, '/api/scan-import/job-1/servicenow').map(i => i.body),
        [{ avit: 'AVIT1234567', confirm: true }],
      );
    },
  );

  it(
    'Scenario: Given a finished import that names no record and another number typed in the ' +
      "import form, when Post to ServiceNow is opened, then the record field is empty: the form's " +
      'number belongs to the next report',
    async () => {
      const job = { id: 'job-1', status: 'done', reportId: 'rep-9', title: 'old.pdf', counts: {} };
      const page = scanImportPage([['/api/scan-import/job-1', response(job)]]);
      page.document.dispatchEvent(new DetailEvent('threatlint:triage-accepted', { detail: job }));
      await settle(6);
      page.node('scanimport-avit').value = 'ISST7654321';
      page.node('scanimport-post').dispatchEvent(new Event('click'));
      assert.equal(page.node('scanimport-snow-dialog').open, true);
      assert.equal(page.node('scanimport-snow-avit').value, '');
    },
  );

  it(
    'Scenario: Given a confirmed post for the followed import that ServiceNow refuses, when it ' +
      'fails, then the dialog shows the server text and the job is read again, so the panel ' +
      'shows the failure the server recorded with a retry',
    async () => {
      const message =
        'Could not upload the report to ISST1234567: ServiceNow did not issue an access token ' +
        '(HTTP 401). Check the ServiceNow client ID and secret in Settings.';
      const job = {
        id: 'job-1',
        status: 'done',
        reportId: 'rep-9',
        title: 'scan.pdf',
        number: 'ISST1234567',
        counts: {},
      };
      const recorded = {
        ...job,
        upload: {
          trigger: 'manual',
          state: 'failed',
          records: [
            {
              number: 'ISST1234567',
              state: 'failed',
              step: 'token',
              upstreamStatus: 401,
              message,
            },
          ],
          message: `Not uploaded to ISST1234567: ${message}`,
          attempts: 1,
          startedAt: 1,
          finishedAt: 2,
          // The server computes it: a retry redoes a failed post to the import's own record.
          retryable: true,
        },
      };
      let answer = job;
      const page = scanImportPage([
        ['/api/scan-import/job-1', () => response(answer)],
        [
          '/api/scan-import/job-1/servicenow',
          () => {
            answer = recorded;
            return response(
              { error: message, step: 'token', record: 'ISST1234567' },
              { status: 502 },
            );
          },
        ],
      ]);
      page.document.dispatchEvent(new DetailEvent('threatlint:triage-accepted', { detail: job }));
      await settle(6);
      assert.equal(page.node('scanimport-upload').hidden, true);
      page.node('scanimport-post').dispatchEvent(new Event('click'));
      await page.post('ISST1234567');
      await settle(4);
      assert.equal(page.node('scanimport-snow-error').textContent, message);
      assert.equal(page.node('scanimport-upload').hidden, false);
      assert.equal(
        page.node('scanimport-upload-message').textContent,
        `Not uploaded to ISST1234567: ${message}`,
      );
      assert.equal(page.node('scanimport-upload-retry').hidden, false);
    },
  );

  it(
    'Scenario: Given ready model settings with a key, when a report is uploaded and a review is ' +
      'attached to ServiceNow, then the key is sent only in the upload body',
    async () => {
      const key = 'synthetic-import-key';
      class FileReader {
        readAsDataURL() {
          this.result = 'data:application/pdf;base64,QUJD';
          queueMicrotask(() => this.onload());
        }
      }
      const job = { id: 'job-1', status: 'failed', title: 'scan.pdf', counts: {} };
      const page = scanImportPage(
        [
          [
            '/api/scan-import',
            request =>
              request.method === 'POST'
                ? response({ id: 'job-1', status: 'queued' })
                : response([]),
          ],
          ['/api/scan-import/job-1', response(job)],
          ['/api/servicenow/attach-review', response({ actions: [] })],
        ],
        { FileReader },
      );
      const settings = { provider: 'openai', model: 'm', apiKey: key };
      page.document.dispatchEvent(
        new DetailEvent('threatlint:context', { detail: { ready: true, settings } }),
      );
      page.node('scanimport-file').files = [{ name: 'scan.pdf', size: 3 }];
      page.node('scanimport-file').dispatchEvent(new Event('change'));
      page.node('scanimport-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(8);
      attachReview(page, review);
      await page.post('ISST1234567');
      const [upload] = posts(page.requests, '/api/scan-import');
      assert.equal(upload.body.apiKey, key);
      assert.equal(upload.body.content, 'QUJD');
      assert.equal(posts(page.requests, '/api/servicenow/attach-review').length, 1);
      for (const request of page.requests.filter(item => item !== upload)) {
        const leaving = JSON.stringify([request.url, { ...request.init, signal: undefined }]);
        assert.equal(leaving.includes(key), false, request.url);
      }
    },
  );
});

describe('Feature: scan-import jobs are labelled by their source', () => {
  const jobs = [
    { id: 'j1', source: 'generic', title: 'Scanner-neutral report', status: 'done', counts: {} },
    { id: 'j2', source: 'codesonar', title: 'CodeSonar report', status: 'done', counts: {} },
  ];
  const labelsPage = async () => {
    const page = scanImportPage([
      ['/api/scan-import', response(jobs)],
      ['/api/scan-import/j1', response(jobs[0])],
      ['/api/scan-import/j2', response(jobs[1])],
    ]);
    await settle(8);
    return page;
  };
  const viewButton = (page, title) =>
    page
      .node('scanimport-history')
      .querySelectorAll('button')
      .find(item => item.getAttribute('aria-label') === `View import ${title}`);

  it(
    'Scenario: Given imports from generic and codesonar, when the history and each job are ' +
      'shown, then they read the catalogue labels "Scanner PDF" and "CodeSonar"',
    async () => {
      const page = await labelsPage();
      const meta = page
        .node('scanimport-history')
        .querySelectorAll('p')
        .map(item => item.textContent.split(' · ')[0]);
      assert.deepEqual(meta, ['Scanner PDF', 'CodeSonar']);
      const eyebrows = [];
      for (const job of jobs) {
        viewButton(page, job.title).click();
        eyebrows.push(page.node('scanimport-job-eyebrow').textContent);
      }
      assert.deepEqual(eyebrows, ['SCANNER PDF IMPORT', 'CODESONAR IMPORT']);
    },
  );
});

// --- Scan import job polling

const IMPORT_QUEUED = { id: 'job-1', status: 'queued', source: 'generic', title: 'scan.pdf' };
const importAnswer = (status, extra = {}) =>
  response({ id: 'job-1', source: 'generic', title: 'scan.pdf', status, counts: {}, ...extra });

/** A scan-import page whose job-1 and job-2 polls are each held until the scenario answers. */
async function importPolling() {
  const timers = recordingTimers();
  const first = heldReplies();
  const second = heldReplies();
  const page = scanImportPage(
    [
      ['/api/scan-import/job-1', first.route],
      ['/api/scan-import/job-2', second.route],
    ],
    timers.globals,
  );
  const published = [];
  page.document.addEventListener('threatlint:scanimport-job', event =>
    published.push(event.detail),
  );
  await settle(4);
  const follow = (job = IMPORT_QUEUED) =>
    page.document.dispatchEvent(new DetailEvent('threatlint:triage-accepted', { detail: job }));
  const polls = (id = 'job-1') =>
    page.requests.filter(request => request.url === `/api/scan-import/${id}`).length;
  const history = () =>
    page.requests.filter(request => request.url === '/api/scan-import' && !request.method).length;
  const status = () => page.node('scanimport-status').textContent;
  return {
    page,
    timers,
    answers: first.answers,
    others: second.answers,
    follow,
    polls,
    history,
    status,
    published,
  };
}

describe('Feature: a scan import is followed until it ends', () => {
  it(
    'Scenario: Given a live job, when each answer arrives, then the next poll comes 1000 ms ' +
      'later until a terminal status, after which the history is loaded once',
    async () => {
      const job = await importPolling();
      job.follow();
      await settle(2);
      assert.equal(job.polls(), 1);
      job.answers[0].resolve(importAnswer('parsing'));
      await settle(4);
      assert.deepEqual(job.timers.list(), ['timeout 1000']);
      assert.equal(job.status(), 'Parsing the report into findings…');
      const history = job.history();
      job.timers.fire();
      await settle(2);
      assert.equal(job.polls(), 2);
      job.answers[1].resolve(importAnswer('done', { counts: { total: 0 }, reviewedCount: 0 }));
      await settle(6);
      assert.deepEqual(job.timers.list(), []);
      assert.equal(job.history(), history + 1);
      assert.equal(job.published.length, 1);
    },
  );

  it(
    "Scenario: Given a poll that fails with a 500, then the status reads 'Could not read the " +
      "import status: … Retrying…' and the retry comes 3000 ms later",
    async () => {
      const job = await importPolling();
      job.follow();
      await settle(2);
      job.answers[0].resolve(response({ error: 'Runner busy.' }, { status: 500 }));
      await settle(4);
      assert.equal(job.status(), 'Could not read the import status: Runner busy. Retrying…');
      assert.deepEqual(job.timers.list(), ['timeout 3000']);
      job.timers.fire();
      await settle(2);
      assert.equal(job.polls(), 2);
    },
  );

  it(
    'Scenario: Given every poll answers 401, 403 or 409, then polling keeps retrying every ' +
      '3000 ms with the server text',
    async () => {
      const job = await importPolling();
      job.follow();
      await settle(2);
      const refusals = [
        [401, 'Sign in again.'],
        [403, 'This profile may not read imports.'],
        [409, 'Your active profile changed.'],
      ];
      for (const [index, [code, message]] of refusals.entries()) {
        job.answers[index].resolve(response({ error: message }, { status: code }));
        await settle(4);
        assert.equal(job.status(), `Could not read the import status: ${message} Retrying…`);
        assert.deepEqual(job.timers.list(), ['timeout 3000'], String(code));
        job.timers.fire();
        await settle(2);
      }
      assert.equal(job.polls(), 4);
    },
  );

  it(
    'Scenario: Given a poll in flight, when the same job is followed again, then one chain ' +
      'polls it, the superseded answer is dropped and threatlint:scanimport-job fires once',
    async () => {
      const job = await importPolling();
      job.follow();
      await settle(2);
      job.follow();
      await settle(2);
      assert.equal(job.polls(), 2);
      job.answers[0].resolve(importAnswer('parsing'));
      job.answers[1].resolve(importAnswer('parsing'));
      await settle(4);
      assert.deepEqual(job.timers.list(), ['timeout 1000']);
      job.timers.fire();
      await settle(2);
      assert.equal(job.polls(), 3);
      job.answers[2].resolve(importAnswer('done', { counts: { total: 0 } }));
      await settle(6);
      assert.equal(job.published.length, 1);
      assert.deepEqual(job.timers.list(), []);
    },
  );

  it(
    "Scenario: Given another job is followed while a poll is in flight, when the first job's " +
      'answer arrives late, then it is not rendered and does not poll again',
    async () => {
      const job = await importPolling();
      job.follow();
      await settle(2);
      job.follow({ ...IMPORT_QUEUED, id: 'job-2', title: 'second.pdf' });
      await settle(2);
      assert.equal(job.polls('job-2'), 1);
      job.answers[0].resolve(importAnswer('parsing', { title: 'late.pdf' }));
      await settle(4);
      assert.equal(job.page.node('scanimport-job-title').textContent, 'second.pdf');
      assert.deepEqual(job.timers.list(), []);
    },
  );

  it(
    'Scenario: Given a poll answer that makes the render throw, then polling stops, the ' +
      'status text is unchanged and nothing goes unhandled',
    async () => {
      let job;
      const unhandled = await collectUnhandledRejections(async () => {
        job = await importPolling();
        job.follow();
        await settle(2);
        assert.equal(job.status(), 'Queued. The runner starts it shortly.');
        job.answers[0].resolve(response(null));
        await settle(6);
      });
      assert.equal(job.polls(), 1);
      assert.deepEqual(job.timers.list(), []);
      assert.equal(job.status(), 'Queued. The runner starts it shortly.');
      assert.deepEqual(unhandled, []);
    },
  );
});

describe('Feature: the triage page leaves the saved report to the Findings page', () => {
  const done = (extra = {}) =>
    importAnswer('done', {
      reportId: 'rep-9',
      counts: { total: 3, tp: 2, fp: 1, unverified: 1 },
      reviewedCount: 3,
      findings: [{ id: 'F-1', title: '<img src=x onerror=alert(1)>', severity: 'HIGH' }],
      ...extra,
    });
  const shownFindings = page => {
    const details = [];
    page.document.addEventListener('threatlint:show-findings', event =>
      details.push(plain(event.detail)),
    );
    return details;
  };

  it(
    'Scenario: Given index.html, when the import result is read, then it holds the counts, View ' +
      'findings, Report library and the posting actions, and no report link, download or ' +
      'findings table',
    () => {
      const html = publicSource('index.html');
      const result = /<div id="scanimport-result"[\s\S]*?<\/section>/.exec(html)[0];
      for (const id of [
        'scanimport-view-findings',
        'scanimport-view-library',
        'scanimport-post',
        'scanimport-post-dojo',
        'scanimport-post-sonar',
        'scanimport-count-total',
      ])
        assert.ok(result.includes(`id="${id}"`), id);
      for (const gone of [
        'scanimport-open-report',
        'scanimport-download-md',
        'scanimport-download-pdf',
        'scanimport-findings',
        '<table',
        '<a ',
      ])
        assert.equal(result.includes(gone), false, gone);
      assert.match(result, /View findings →/);
      assert.match(result, /Report library →/);
    },
  );

  it(
    'Scenario: Given a finished import, when it arrives, then the status says where the ' +
      'findings and the report went and no finding of the report is rendered on the page',
    async () => {
      const job = await importPolling();
      job.follow();
      await settle(2);
      job.answers[0].resolve(done());
      await settle(6);
      assert.equal(
        job.status(),
        'Triage complete · 3 findings. Posted to Findings; the report is in the Report library.',
      );
      assert.equal(job.page.node('scanimport-result').hidden, false);
      assert.equal(job.page.node('scanimport-findings'), null);
      assert.equal(job.page.node('scanimport-view-findings').disabled, false);
      assert.equal(job.page.node('scanimport-upload').hidden, true, 'no record, no upload');
      const pageText = IDS.map(({ id }) => job.page.node(id)?.textContent || '').join('\n');
      assert.doesNotMatch(pageText, /onerror/, "the report's findings stay on the Findings page");
    },
  );

  it(
    'Scenario: Given a finished import, when View findings and then Report library are ' +
      'pressed, then threatlint:show-findings carries its report id with the findings and then ' +
      'the library section, and nothing else is requested',
    async () => {
      const job = await importPolling();
      const details = shownFindings(job.page);
      job.follow();
      await settle(2);
      job.answers[0].resolve(done());
      await settle(6);
      const before = job.page.requests.length;
      job.page.node('scanimport-view-findings').click();
      job.page.node('scanimport-view-library').click();
      assert.deepEqual(details, [
        { reportId: 'rep-9', section: 'findings' },
        { reportId: 'rep-9', section: 'library' },
      ]);
      assert.equal(job.page.requests.length, before);
    },
  );

  it(
    'Scenario: Given the saved report was deleted, when the result is shown, then View ' +
      'findings is disabled and Report library opens the library without a report id',
    async () => {
      const job = await importPolling();
      const details = shownFindings(job.page);
      job.follow();
      await settle(2);
      job.answers[0].resolve(done());
      await settle(6);
      job.page.document.dispatchEvent(
        new DetailEvent('threatlint:report-deleted', { detail: { reportId: 'rep-9' } }),
      );
      assert.match(job.status(), /The saved report has been deleted from the Report library\.$/);
      assert.equal(job.page.node('scanimport-view-findings').disabled, true);
      assert.equal(job.page.node('scanimport-post').disabled, true);
      job.page.node('scanimport-view-library').click();
      assert.deepEqual(details, [{ section: 'library' }]);
    },
  );
});

// --- Scan import: the automatic upload of the saved report to its ServiceNow record

const RECORD = 'ISST0035859';
const RECORD_URL = 'https://snow.example.test/nav_to.do?uri=u_isst.do%3Fsys_id%3D0123456789';
// The step error's reason, and the full message the record keeps (record-upload.cjs shapes both).
const REASON =
  'ServiceNow refused the report upload (HTTP 403). Give the integration account create access ' +
  'to attachments on this table.';
const FAILURE = `Could not upload the report to ISST0035859: ${REASON}`;
// A failed upload is retryable here, as the server computes it (upload.retryable) for a failed upload
// to the import's own record; the scan-import UI offers Retry upload only then.
const uploadOf = (state, records, extra = {}) => ({
  trigger: 'auto',
  state,
  records,
  message: '',
  attempts: 1,
  startedAt: 1,
  finishedAt: ['succeeded', 'failed'].includes(state) ? 2 : null,
  ...(state === 'failed' ? { retryable: true } : {}),
  ...extra,
});
const uploadedJob = upload => ({
  id: 'job-1',
  source: 'mobsf',
  title: 'scan.pdf',
  status: 'done',
  reportId: 'rep-9',
  number: RECORD,
  counts: { total: 31, tp: 27, fp: 4, unverified: 27 },
  reviewedCount: 31,
  upload,
});

/**
 * A scan-import page following job-1, whose polls answer `answers` in order (the last one
 * repeats); `table` routes any other request first.
 */
async function uploadPage(answers, table = []) {
  const timers = recordingTimers();
  const queue = [...answers];
  const page = scanImportPage(
    [
      ...table,
      ['/api/scan-import/job-1', () => response(queue.length > 1 ? queue.shift() : queue[0])],
    ],
    timers.globals,
  );
  const published = [];
  page.document.addEventListener('threatlint:scanimport-job', event =>
    published.push(event.detail),
  );
  await settle(4);
  page.document.dispatchEvent(
    new DetailEvent('threatlint:triage-accepted', { detail: { ...IMPORT_QUEUED } }),
  );
  await settle(6);
  const node = page.node;
  return {
    page,
    timers,
    published,
    polls: () => page.requests.filter(request => request.url === '/api/scan-import/job-1').length,
    history: () =>
      page.requests.filter(request => request.url === '/api/scan-import' && !request.method).length,
    async tick() {
      timers.fire();
      await settle(6);
    },
    upload: () => ({
      hidden: node('scanimport-upload').hidden,
      pill: node('scanimport-upload-state').textContent,
      tone: node('scanimport-upload-state').className,
      message: node('scanimport-upload-message').textContent,
      links: node('scanimport-upload-records').children.map(link => ({
        text: link.textContent,
        href: link.getAttribute('href'),
        target: link.getAttribute('target'),
        rel: link.getAttribute('rel'),
        label: link.getAttribute('aria-label'),
      })),
      retry: !node('scanimport-upload-retry').hidden,
      error: node('scanimport-upload-error').textContent,
    }),
  };
}

describe('Feature: the upload of a finished import to its ServiceNow record is shown and followed', () => {
  it(
    'Scenario: Given triage finished and the upload is pending then uploading, when each answer ' +
      'arrives, then the pill and line say so and the job is polled every 1000 ms until the ' +
      'upload succeeds, after which polling stops',
    async () => {
      const job = await uploadPage([
        uploadedJob(uploadOf('pending', [{ number: RECORD, state: 'pending' }])),
        uploadedJob(uploadOf('uploading', [{ number: RECORD, state: 'uploading' }])),
        uploadedJob(
          uploadOf('succeeded', [{ number: RECORD, state: 'succeeded', url: RECORD_URL }]),
        ),
      ]);
      assert.deepEqual(job.upload(), {
        hidden: false,
        pill: 'UPLOAD QUEUED',
        tone: 'operations-pill is-running',
        message: `Waiting to upload the report to ${RECORD}…`,
        links: [],
        retry: false,
        error: '',
      });
      assert.equal(
        job.page.node('scanimport-status').textContent,
        'Triage complete · 31 findings. Posted to Findings; the report is in the Report library.',
      );
      assert.deepEqual(job.timers.list(), ['timeout 1000'], 'a pending upload is still followed');
      await job.tick();
      assert.equal(job.upload().pill, 'UPLOADING');
      assert.equal(job.upload().message, `Uploading the report to ${RECORD}…`);
      assert.deepEqual(job.timers.list(), ['timeout 1000']);
      await job.tick();
      assert.equal(job.polls(), 3);
      assert.deepEqual(job.timers.list(), [], 'a finished upload ends the polling');
      assert.equal(job.upload().pill, 'UPLOADED');
      assert.equal(job.upload().tone, 'operations-pill is-connected');
      assert.equal(job.upload().message, `Uploaded to ${RECORD}.`);
    },
  );

  it(
    'Scenario: Given the upload changes state twice after triage, when the job is followed, ' +
      'then threatlint:scanimport-job is published and the history reloaded once per change, ' +
      'not once per poll',
    async () => {
      const uploading = uploadedJob(
        uploadOf('uploading', [{ number: RECORD, state: 'uploading' }]),
      );
      const job = await uploadPage([
        uploading,
        uploading,
        uploadedJob(uploadOf('succeeded', [{ number: RECORD, state: 'succeeded' }])),
      ]);
      const history = job.history();
      await job.tick();
      assert.equal(job.published.length, 1, 'the same uploading answer publishes nothing new');
      assert.equal(job.history(), history);
      await job.tick();
      assert.deepEqual(
        job.published.map(item => item.upload.state),
        ['uploading', 'succeeded'],
      );
      assert.equal(job.history(), history + 1);
    },
  );

  it(
    'Scenario: Given a succeeded upload with the record URL from the server, when it is shown, ' +
      'then Open record links to that https URL in a new tab without opener or referrer',
    async () => {
      const job = await uploadPage([
        uploadedJob(
          uploadOf('succeeded', [{ number: RECORD, state: 'succeeded', url: RECORD_URL }]),
        ),
      ]);
      assert.deepEqual(job.upload().links, [
        {
          text: 'Open record ↗',
          href: RECORD_URL,
          target: '_blank',
          rel: 'noopener noreferrer',
          label: `Open ${RECORD} in ServiceNow (new tab)`,
        },
      ]);
      assert.equal(job.upload().retry, false);
    },
  );

  it(
    'Scenario: Given record URLs that are not plain https (http, javascript:, credentials, ' +
      'relative, missing), when the succeeded upload is shown, then no link is made for them',
    async () => {
      const urls = [
        'http://snow.example.test/nav_to.do',
        'javascript:alert(1)',
        'https://user:secret@snow.example.test/nav_to.do',
        '/nav_to.do?uri=x',
        undefined,
      ];
      const job = await uploadPage([
        uploadedJob(
          uploadOf(
            'succeeded',
            urls.map((url, index) => ({
              number: `ISST00000000${index}`,
              state: 'succeeded',
              url,
            })),
          ),
        ),
      ]);
      assert.deepEqual(job.upload().links, []);
      assert.match(job.upload().message, /^Uploaded to ISST000000000, ISST000000001, /);
    },
  );

  it(
    'Scenario: Given an upload to two AVITs of which one failed, when it is shown, then each ' +
      'record has its own line, the uploaded one links by number and Retry upload is offered',
    async () => {
      const job = await uploadPage([
        uploadedJob(
          uploadOf('failed', [
            { number: 'AVIT0000001', state: 'succeeded', url: `${RECORD_URL}1` },
            { number: 'AVIT0000002', state: 'failed', step: 'upload-report', message: 'Refused.' },
          ]),
        ),
      ]);
      assert.equal(
        job.upload().message,
        'Uploaded to AVIT0000001. Not uploaded to AVIT0000002: Refused.',
      );
      assert.deepEqual(
        job.upload().links.map(link => [link.text, link.href]),
        [['Open AVIT0000001 ↗', `${RECORD_URL}1`]],
      );
      assert.equal(job.upload().retry, true);
    },
  );

  it(
    'Scenario: Given a failed upload, when it is shown, then the pill reads NOT UPLOADED, the ' +
      "line is the server's summary naming the record and the specific reason, and Retry upload " +
      'is offered',
    async () => {
      const job = await uploadPage([
        uploadedJob(
          uploadOf(
            'failed',
            [
              {
                number: RECORD,
                state: 'failed',
                step: 'upload-report',
                upstreamStatus: 403,
                code: 'servicenow_upload',
                message: FAILURE,
              },
            ],
            { message: `Not uploaded to ${RECORD}: ${REASON}` },
          ),
        ),
      ]);
      assert.deepEqual(job.upload(), {
        hidden: false,
        pill: 'NOT UPLOADED',
        tone: 'operations-pill is-failed',
        message: `Not uploaded to ${RECORD}: ${REASON}`,
        links: [],
        retry: true,
        error: '',
      });
      assert.equal(
        job.page.node('scanimport-job-status').textContent,
        'DONE',
        'an upload failure never turns the triage into an error',
      );
      assert.deepEqual(job.timers.list(), []);
    },
  );

  it(
    'Scenario: Given a failed upload without a summary, when it is shown, then the line is built ' +
      "from each record: the server's specific error for a failed one",
    async () => {
      const job = await uploadPage([
        uploadedJob(uploadOf('failed', [{ number: RECORD, state: 'failed', message: FAILURE }])),
      ]);
      assert.equal(job.upload().message, `Not uploaded to ${RECORD}: ${FAILURE}`);
    },
  );

  it(
    'Scenario: Given a failed upload whose record says nothing, or with no record at all, when ' +
      'it is shown, then the line still says it was not uploaded and asks for a retry',
    async () => {
      const silent = await uploadPage([
        uploadedJob(uploadOf('failed', [{ number: RECORD, state: 'failed' }])),
      ]);
      assert.equal(
        silent.upload().message,
        `Not uploaded to ${RECORD}: no reason was recorded. Retry the upload.`,
      );
      const summary = 'Not uploaded: the ServiceNow settings are missing.';
      const bare = await uploadPage([uploadedJob(uploadOf('failed', [], { message: summary }))]);
      assert.equal(bare.upload().message, summary);
    },
  );

  it(
    'Scenario: Given a failed upload, when Retry upload is pressed, then one confirmed request ' +
      'is sent, the answer is shown and the job is followed again until the upload ends',
    async () => {
      const failed = uploadedJob(
        uploadOf('failed', [{ number: RECORD, state: 'failed', message: FAILURE }]),
      );
      const retried = uploadedJob(
        uploadOf('pending', [{ number: RECORD, state: 'pending' }], {
          trigger: 'retry',
          attempts: 2,
        }),
      );
      const job = await uploadPage(
        [
          failed,
          uploadedJob(
            uploadOf('succeeded', [{ number: RECORD, state: 'succeeded', url: RECORD_URL }], {
              trigger: 'retry',
            }),
          ),
        ],
        [['/api/scan-import/job-1/upload', response(retried)]],
      );
      assert.deepEqual(job.timers.list(), []);
      job.page.node('scanimport-upload-retry').click();
      await settle(6);
      assert.deepEqual(
        posts(job.page.requests, '/api/scan-import/job-1/upload').map(request => request.body),
        [{ confirm: true }],
      );
      assert.equal(job.upload().pill, 'UPLOAD QUEUED');
      assert.equal(job.upload().retry, false);
      assert.deepEqual(job.timers.list(), ['timeout 1000'], 'the retried upload is followed');
      await job.tick();
      assert.equal(job.upload().message, `Uploaded to ${RECORD}.`);
      assert.deepEqual(job.timers.list(), []);
    },
  );

  it(
    'Scenario: Given the retry is refused because an upload already runs (409), when it ' +
      'answers, then the server text is shown under the status and the job is read again',
    async () => {
      const failed = uploadedJob(
        uploadOf('failed', [{ number: RECORD, state: 'failed', message: FAILURE }]),
      );
      const job = await uploadPage(
        [failed, uploadedJob(uploadOf('uploading', [{ number: RECORD, state: 'uploading' }]))],
        [
          [
            '/api/scan-import/job-1/upload',
            response(
              { error: `The report is already being uploaded to ${RECORD}.` },
              { status: 409 },
            ),
          ],
        ],
      );
      const polls = job.polls();
      job.page.node('scanimport-upload-retry').click();
      await settle(6);
      assert.equal(
        job.upload().error,
        `Could not retry the upload: The report is already being uploaded to ${RECORD}.`,
      );
      assert.equal(job.page.node('scanimport-upload-retry').disabled, false);
      await job.tick();
      assert.equal(job.polls(), polls + 1);
      assert.equal(job.upload().pill, 'UPLOADING');
      assert.equal(job.upload().error, '', 'the explanation goes once the upload moves on');
    },
  );

  it(
    'Scenario: Given the retry fails for another reason (500), when it answers, then the ' +
      'server text is shown, Retry upload is usable again and nothing is polled',
    async () => {
      const failed = uploadedJob(
        uploadOf('failed', [{ number: RECORD, state: 'failed', message: FAILURE }]),
      );
      const job = await uploadPage(
        [failed],
        [['/api/scan-import/job-1/upload', response({ error: 'Runner busy.' }, { status: 500 })]],
      );
      job.page.node('scanimport-upload-retry').click();
      await settle(6);
      assert.equal(job.upload().error, 'Could not retry the upload: Runner busy.');
      assert.equal(job.upload().retry, true);
      assert.equal(job.page.node('scanimport-upload-retry').disabled, false);
      assert.deepEqual(job.timers.list(), []);
    },
  );

  it(
    'Scenario: Given imports whose uploads succeeded, failed and run, when the history is ' +
      'listed, then each row states its upload outcome and an import without one states none',
    async () => {
      const items = [
        {
          ...uploadedJob(uploadOf('succeeded', [{ number: RECORD, state: 'succeeded' }])),
          id: 'a',
        },
        {
          ...uploadedJob(uploadOf('failed', [{ number: 'SCTASK0012345', state: 'failed' }])),
          id: 'b',
        },
        {
          ...uploadedJob(uploadOf('uploading', [{ number: 'AVIT0000001', state: 'uploading' }])),
          id: 'c',
        },
        { ...uploadedJob(null), id: 'd' },
      ];
      const page = scanImportPage([['/api/scan-import', response(items)]]);
      await settle(8);
      const rows = page.node('scanimport-history').children;
      assert.deepEqual(
        rows.map(row =>
          row
            .querySelectorAll('p')
            .map(line => line.textContent)
            .slice(1),
        ),
        [
          [`Uploaded to ${RECORD}.`],
          ['Not uploaded to SCTASK0012345. View the result for the reason and to retry.'],
          ['Uploading to AVIT0000001…'],
          [],
        ],
      );
    },
  );
});

describe('Feature: a record entered with an import is attached to that import only', () => {
  it(
    'Scenario: Given a report submitted with a ServiceNow record, when the import is accepted, ' +
      'then the record field is cleared so the next report is not attached to it unasked',
    async () => {
      class FileReader {
        readAsDataURL() {
          this.result = 'data:application/pdf;base64,QUJD';
          queueMicrotask(() => this.onload());
        }
      }
      const page = scanImportPage(
        [
          [
            '/api/scan-import',
            request =>
              request.method === 'POST'
                ? response({ id: 'job-1', status: 'queued' })
                : response([]),
          ],
          ['/api/scan-import/job-1', response({ ...IMPORT_QUEUED })],
        ],
        { FileReader },
      );
      page.node('scanimport-file').files = [{ name: 'scan.pdf', size: 3 }];
      page.node('scanimport-file').dispatchEvent(new Event('change'));
      page.node('scanimport-avit').value = ' isst0035859 ';
      page.node('scanimport-form').dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(8);
      const [upload] = posts(page.requests, '/api/scan-import');
      assert.equal(upload.body.number, RECORD);
      assert.equal(page.node('scanimport-avit').value, '');
    },
  );
});

describe('Feature: the threatlint:toast detail each satellite sends', () => {
  const recordToasts = page => {
    const details = [];
    page.document.addEventListener('threatlint:toast', event => details.push(event.detail));
    return details;
  };

  it(
    'Scenario: Given a confirmed DefectDojo post, when scanners.js announces it, then the ' +
      'detail has exactly the keys message and error, with error left undefined',
    async () => {
      const page = scannersPage([['/api/scanners/dojo/resolve', response({ lines: [] })]]);
      const details = recordToasts(page);
      await settle(2);
      page.item({ tool: 'dojo', reference: '123', disposition: 'FALSE POSITIVE', report });
      page.document.getElementById('scanner-dojo-123').querySelector('[data-post]').click();
      await page.confirm();
      assert.deepEqual(
        details.map(detail => Object.keys(detail)),
        [['message', 'error']],
      );
      assert.equal(details[0].message, 'Posted to DefectDojo.');
      assert.equal(details[0].error, undefined);
    },
  );

  it(
    'Scenario: Given a confirmed ServiceNow attachment, when scan-import.js announces it, then ' +
      'the detail has exactly the keys message and error, with error left undefined',
    async () => {
      const reply = response({ actions: ['attached'] });
      const page = scanImportPage([['/api/servicenow/attach-review', reply]]);
      const details = recordToasts(page);
      attachReview(page, review);
      await page.post('ISST1234567');
      assert.deepEqual(
        details.map(detail => Object.keys(detail)),
        [['message', 'error']],
      );
      assert.equal(details[0].message, 'Posted to ServiceNow ISST1234567.');
      assert.equal(details[0].error, undefined);
    },
  );
});
