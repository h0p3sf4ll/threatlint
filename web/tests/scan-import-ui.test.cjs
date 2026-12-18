'use strict';

// scan-import.js as one report set among several: a new upload while others run, live updates
// from threatlint:scan-import-update with polling as the fallback, the server's progress text,
// Stop, the stopped state, and following an import named by threatlint:scan-import-follow. Each
// scenario runs the real web/public file against the fake DOM.

const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  idsFromIndexHtml,
  loadWithKernel,
  response,
  settle,
} = require('./helpers/dom.cjs');

const IDS = idsFromIndexHtml();
const STOPPED = 'Stopped before triage finished. Nothing was posted.';

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

/** Timers a scenario runs by hand: every pending timeout is listed with its delay. */
function recordingTimers() {
  const pending = new Map();
  let next = 1;
  return {
    globals: {
      setTimeout: (callback, ms) => {
        pending.set(next, { callback, ms });
        return next++;
      },
      clearTimeout: id => pending.delete(id),
      setInterval: () => 0,
      clearInterval() {},
    },
    list: () => [...pending.values()].map(({ ms }) => `timeout ${ms}`),
    fire() {
      for (const [id, timer] of [...pending]) {
        pending.delete(id);
        timer.callback();
      }
    },
  };
}

const job = (id, status, extra = {}) => ({
  id,
  status,
  source: 'invicti',
  title: `${id}.json`,
  counts: {},
  createdAt: 1_700_000_000_000,
  updatedAt: 1_700_000_000_000,
  ...extra,
});
const update = scanImport => ({
  type: 'scan_import_update',
  id: scanImport.id,
  status: scanImport.status,
  detail: scanImport.detail || '',
  scanImport,
});

/**
 * A scan-import page. `history` is what GET /api/scan-import lists and `replies` answers requests
 * by URL; every other request (each job read among them) is held until the scenario answers it
 * through `answer(url, body)`.
 */
async function page({ history = [], replies = {}, globals = {} } = {}) {
  const document = createDocument({ ids: IDS });
  const node = id => document.getElementById(id);
  // The Stop button goes after the job's target line, so that line needs a parent on the page.
  document.body.append(node('scanimport-job-target'));
  for (const step of ['queued', 'parsing', 'triaging', 'done']) {
    const item = document.createElement('li');
    item.dataset.step = step;
    node('scanimport-steps').append(item);
  }
  const requests = [];
  const held = [];
  const fetch = async (url, init = {}) => {
    const request = { url, method: init.method, body: init.body && JSON.parse(init.body) };
    requests.push(request);
    if (url === '/api/scan-import' && !init.method) return response(history);
    if (url === '/api/sessions') return response([]);
    if (Object.hasOwn(replies, url)) return replies[url](request);
    const reply = deferred();
    held.push({ url, reply });
    return reply.promise;
  };
  const timers = recordingTimers();
  const window = Object.assign(new EventTarget(), {
    ThreatlintPlatformControls: {
      batchControls: () => document.createElement('div'),
      batchOptions: () => ({}),
    },
    ...globals.window,
  });
  const context = loadWithKernel('poller-pager.js', {
    document,
    window,
    fetch,
    CustomEvent: DetailEvent,
    Node: FakeElement,
    ...timers.globals,
    ...globals.context,
  });
  loadWithKernel('scan-import.js', context);
  await settle(4);
  const published = [];
  document.addEventListener('threatlint:scanimport-job', event => published.push(event.detail));
  const emit = (name, detail) => document.dispatchEvent(new DetailEvent(name, { detail }));
  return {
    document,
    node,
    requests,
    timers,
    published,
    follow: (followed = job('job-1', 'queued')) => emit('threatlint:triage-accepted', followed),
    live: scanImport => emit('threatlint:scan-import-update', update(scanImport)),
    emit,
    /** Answers the oldest held request for `url` and lets the page handle it. */
    async answer(url, body, init) {
      const index = held.findIndex(item => item.url === url);
      assert.ok(index >= 0, `a request for ${url} is held`);
      held.splice(index, 1)[0].reply.resolve(response(body, init));
      await settle(6);
    },
    polls: (id = 'job-1') =>
      requests.filter(request => request.url === `/api/scan-import/${id}` && !request.method)
        .length,
    status: () => node('scanimport-status').textContent,
    stop: () => document.body.querySelectorAll('button').find(item => item.textContent === 'Stop'),
    historyRow: title =>
      node('scanimport-history')
        .querySelectorAll('li')
        .find(row => row.querySelector('h3')?.textContent === title),
  };
}

describe('Feature: a scan import starts while others run', () => {
  it('Scenario: Given a live import, when another file is chosen and uploaded, then the start button is enabled and the page follows the new import', async () => {
    class FileReader {
      readAsDataURL() {
        this.result = 'data:application/json;base64,e30=';
        queueMicrotask(() => this.onload());
      }
    }
    const view = await page({
      globals: { context: { FileReader } },
      replies: {
        '/api/scan-import': request =>
          request.method === 'POST' ? response({ id: 'job-2', status: 'queued' }) : response([]),
      },
    });
    view.follow();
    await view.answer('/api/scan-import/job-1', job('job-1', 'triaging'));
    view.node('scanimport-file').files = [{ name: 'second.json', size: 2 }];
    view.node('scanimport-file').dispatchEvent(new Event('change'));
    assert.equal(view.node('scanimport-start').disabled, false);

    view.node('scanimport-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(8);
    const uploads = view.requests.filter(
      request => request.url === '/api/scan-import' && request.method === 'POST',
    );
    assert.equal(uploads.length, 1);
    assert.equal(view.node('scanimport-job-title').textContent, 'second.json');
    assert.equal(view.polls('job-2'), 1);
  });
});

describe('Feature: live updates draw the followed import and polling is the fallback', () => {
  it('Scenario: Given a followed live import, when a live update arrives, then it is drawn with the server progress text without a poll, and the next poll waits 5000 ms', async () => {
    const view = await page();
    view.follow();
    await view.answer('/api/scan-import/job-1', job('job-1', 'triaging'));
    assert.deepEqual(view.timers.list(), ['timeout 1000']);

    const progress = job('job-1', 'triaging', {
      detail: 'Triaging findings 21–40 of 75',
      updatedAt: 1_700_000_000_500,
    });
    view.live(progress);
    assert.equal(view.status(), 'Triaging findings 21–40 of 75');
    assert.deepEqual(view.timers.list(), ['timeout 5000']);
    assert.equal(view.polls(), 1);

    // The fallback poll finds the state the update already drew: it is not drawn again.
    view.node('scanimport-job-title').textContent = 'drawn once';
    view.timers.fire();
    await settle(2);
    assert.equal(view.polls(), 2);
    await view.answer('/api/scan-import/job-1', progress);
    assert.equal(view.node('scanimport-job-title').textContent, 'drawn once');
    assert.deepEqual(view.timers.list(), ['timeout 5000']);
  });

  it('Scenario: Given a poll in flight, when a live update overtakes it, then the late answer is dropped', async () => {
    const view = await page();
    view.follow();
    view.live(job('job-1', 'parsing', { detail: 'Extracting and redacting findings' }));
    await view.answer('/api/scan-import/job-1', job('job-1', 'queued'));
    assert.equal(view.node('scanimport-job-status').textContent, 'PARSING');
    assert.equal(view.status(), 'Extracting and redacting findings');
  });

  it('Scenario: Given a followed live import, when a finished live update arrives, then the finished import is read once by a poll and drawn with its counts and View findings', async () => {
    const view = await page();
    view.follow();
    await view.answer('/api/scan-import/job-1', job('job-1', 'triaging'));
    const historyLoads = view.requests.filter(request => request.url === '/api/scan-import').length;

    view.live(job('job-1', 'done', { updatedAt: 1_700_000_000_900 }));
    assert.equal(view.polls(), 2, 'the finished state is read at once');
    assert.equal(view.published.length, 0, 'a summary is not drawn as a result');
    // The findings themselves are on the Findings page, which View findings opens.
    const findings = [{ id: 'FR-001', title: 'Reflected XSS', severity: 'HIGH' }];
    await view.answer(
      '/api/scan-import/job-1',
      job('job-1', 'done', {
        counts: { total: 1, tp: 1 },
        reviewedCount: 1,
        reportId: 'rep-1',
        findings,
      }),
    );
    assert.equal(view.published.length, 1);
    assert.equal(view.node('scanimport-result').hidden, false);
    assert.equal(view.node('scanimport-count-total').textContent, '1');
    assert.equal(view.node('scanimport-count-tp').textContent, '1');
    assert.equal(view.node('scanimport-view-findings').disabled, false);
    assert.deepEqual(view.timers.list(), []);
    assert.equal(
      view.requests.filter(request => request.url === '/api/scan-import').length,
      historyLoads + 1,
    );
  });

  it('Scenario: Given a live import with no live updates, when polls answer with server progress text, then the text is shown and polls keep the 1000 ms pace', async () => {
    const view = await page();
    view.follow();
    await view.answer('/api/scan-import/job-1', job('job-1', 'queued', { detail: 'Queued' }));
    assert.equal(
      view.status(),
      'Queued. The runner starts it shortly.',
      'a detail that only repeats the status adds nothing',
    );
    view.timers.fire();
    await settle(2);
    await view.answer(
      '/api/scan-import/job-1',
      job('job-1', 'triaging', { detail: 'Reading source (read_file)' }),
    );
    assert.equal(view.status(), 'Reading source (read_file)');
    assert.deepEqual(view.timers.list(), ['timeout 1000']);
  });

  it('Scenario: Given live updates for imports the page does not follow, then only their history rows change, and a new import is listed first', async () => {
    const view = await page({
      history: [job('job-1', 'triaging'), job('job-2', 'queued', { createdAt: 1 })],
    });
    view.follow(job('job-1', 'triaging'));
    view.live(job('job-2', 'triaging', { detail: 'Triaging findings 1–20 of 40' }));
    const row = view.historyRow('job-2.json');
    assert.equal(row.querySelector('.operations-pill').textContent, 'TRIAGING');
    assert.match(row.querySelector('p').textContent, / · Triaging findings 1–20 of 40$/);
    assert.equal(view.node('scanimport-job-title').textContent, 'job-1.json');

    view.live(job('job-3', 'queued'));
    const titles = view
      .node('scanimport-history')
      .querySelectorAll('h3')
      .map(title => title.textContent);
    assert.deepEqual(titles, ['job-3.json', 'job-1.json', 'job-2.json']);
  });

  it('Scenario: Given scan-import-update details that do not name a well-formed job, when they arrive, then nothing is drawn, listed or requested', async () => {
    const view = await page({ history: [job('job-1', 'triaging')] });
    view.follow(job('job-1', 'triaging'));
    await view.answer('/api/scan-import/job-1', job('job-1', 'triaging'));
    const before = {
      requests: view.requests.length,
      status: view.status(),
      history: view.node('scanimport-history').textContent,
    };
    const valid = job('job-1', 'triaging', { detail: 'changed', updatedAt: 2_000_000_000_000 });
    for (const detail of [
      null,
      'job-1',
      { type: 'scan_import_update', id: 'job-1' },
      { ...update(valid), id: 'job-2' },
      update({ ...valid, id: '../job-1' }),
      update({ ...valid, id: 7 }),
      update({ ...valid, status: 'hacked' }),
      update({ ...valid, status: 'constructor' }),
    ])
      view.emit('threatlint:scan-import-update', detail);
    await settle(4);
    assert.deepEqual(
      {
        requests: view.requests.length,
        status: view.status(),
        history: view.node('scanimport-history').textContent,
      },
      before,
    );
  });
});

describe('Feature: the followed import can be stopped', () => {
  it('Scenario: Given a followed live import, when Stop is pressed, then one cancel request is sent and the import reads Stopping… until it ends Stopped', async () => {
    const view = await page({
      replies: {
        '/api/scan-import/job-1/cancel': () => response({ id: 'job-1', accepted: true }),
      },
    });
    view.follow();
    await view.answer('/api/scan-import/job-1', job('job-1', 'triaging'));
    const stop = view.stop();
    assert.equal(stop.hidden, false);
    assert.equal(stop.getAttribute('aria-label'), 'Stop import job-1.json');

    stop.click();
    await settle(4);
    const cancels = view.requests.filter(request => request.url.endsWith('/cancel'));
    assert.deepEqual(
      cancels.map(request => [request.url, request.method, request.body]),
      [['/api/scan-import/job-1/cancel', 'POST', {}]],
    );
    assert.equal(view.status(), 'Stopping…');
    assert.equal(stop.disabled, true);
    stop.click();
    await settle(2);
    assert.equal(view.requests.filter(request => request.url.endsWith('/cancel')).length, 1);

    // A progress update that was already on its way keeps the Stopping… text.
    view.live(job('job-1', 'triaging', { detail: 'Reading source (grep)', updatedAt: 2 }));
    assert.equal(view.status(), 'Stopping…');

    view.live(job('job-1', 'cancelled', { error: STOPPED, updatedAt: 3 }));
    await view.answer(
      '/api/scan-import/job-1',
      job('job-1', 'cancelled', { error: STOPPED, updatedAt: 3 }),
    );
    assert.equal(view.status(), STOPPED);
    assert.equal(stop.hidden, true);
    const pill = view.node('scanimport-job-status');
    assert.deepEqual([pill.textContent, pill.className], ['STOPPED', 'operations-pill is-stopped']);
    const steps = view
      .node('scanimport-steps')
      .children.map(item => [item.dataset.step, item.className, item.hasAttribute('aria-current')]);
    assert.deepEqual(steps, [
      ['queued', 'complete', false],
      ['parsing', 'complete', false],
      ['triaging', '', false],
      ['done', '', false],
    ]);
    assert.deepEqual(view.timers.list(), []);
  });

  it('Scenario: Given an import that ended before its stop arrived, when the stop is not accepted, then the import is read again at once', async () => {
    const view = await page({
      replies: {
        '/api/scan-import/job-1/cancel': () => response({ id: 'job-1', accepted: false }),
      },
    });
    view.follow();
    await view.answer('/api/scan-import/job-1', job('job-1', 'triaging'));
    view.stop().click();
    await settle(4);
    assert.equal(view.polls(), 2);
    // A failed job carries its reason in an error field: it is the job, not a failed read.
    await view.answer('/api/scan-import/job-1', job('job-1', 'error', { error: 'Model failed' }));
    assert.equal(view.status(), 'Model failed');
    assert.deepEqual(view.timers.list(), []);
  });

  it('Scenario: Given a stop the server refuses, when Stop is pressed, then the reason is shown and Stop can be pressed again', async () => {
    const view = await page({
      replies: {
        '/api/scan-import/job-1/cancel': () =>
          response({ error: 'Forbidden for this profile.' }, { status: 403 }),
      },
    });
    view.follow();
    await view.answer('/api/scan-import/job-1', job('job-1', 'parsing'));
    view.stop().click();
    await settle(4);
    assert.equal(view.status(), 'Could not stop the import: Forbidden for this profile.');
    assert.equal(view.stop().disabled, false);
    assert.equal(view.stop().hidden, false);
  });

  it('Scenario: Given a viewer profile, when a live import is followed, then no Stop button is offered', async () => {
    const view = await page({
      globals: { window: { ThreatlintProfile: { permissions: { review: false } } } },
    });
    view.follow();
    await view.answer('/api/scan-import/job-1', job('job-1', 'triaging'));
    assert.equal(view.stop().hidden, true);
  });

  it('Scenario: Given a stopped import in the history, when it is listed, then it reads STOPPED with the server message and offers Details', async () => {
    const view = await page({
      history: [job('job-1', 'cancelled', { error: STOPPED })],
    });
    const row = view.historyRow('job-1.json');
    const pill = row.querySelector('.operations-pill');
    assert.deepEqual([pill.textContent, pill.className], ['STOPPED', 'operations-pill is-stopped']);
    assert.equal(row.querySelector('.report-card-status').textContent, STOPPED);
    assert.equal(row.querySelector('button').textContent, 'Details');
  });
});

describe('Feature: threatlint:scan-import-follow opens one import', () => {
  it('Scenario: Given an import in the history, when it is followed by id, then the page follows it at once', async () => {
    const view = await page({ history: [job('job-2', 'triaging')] });
    view.emit('threatlint:scan-import-follow', { id: 'job-2' });
    assert.equal(view.node('scanimport-job-title').textContent, 'job-2.json');
    assert.equal(view.node('scanimport-job').hidden, false);
    assert.equal(view.polls('job-2'), 1);
  });

  it('Scenario: Given one import followed, when another in the history is followed, then the History highlight moves to it at once', async () => {
    const view = await page({
      history: [job('job-1', 'triaging'), job('job-2', 'triaging', { createdAt: 1 })],
    });
    const highlighted = () =>
      view
        .node('scanimport-history')
        .querySelectorAll('li')
        .filter(row => row.classList.contains('selected'))
        .map(row => row.querySelector('h3').textContent);
    view.follow(job('job-1', 'triaging'));
    assert.deepEqual(highlighted(), ['job-1.json']);
    view.emit('threatlint:scan-import-follow', { id: 'job-2' });
    assert.deepEqual(highlighted(), ['job-2.json'], 'only the import the panel shows');
    // A live update redraws job-2's row alone; still one highlight.
    view.live(job('job-2', 'triaging', { detail: 'Triaging findings 1–20 of 40' }));
    assert.deepEqual(highlighted(), ['job-2.json']);
  });

  it('Scenario: Given an id the page has not listed, when it is followed, then the import is read first and then followed', async () => {
    const view = await page();
    view.follow();
    view.emit('threatlint:scan-import-follow', { id: 'job-9' });
    await settle(2);
    assert.equal(view.node('scanimport-job-title').textContent, 'job-1.json');
    await view.answer('/api/scan-import/job-9', job('job-9', 'parsing'));
    assert.equal(view.node('scanimport-job-title').textContent, 'job-9.json');
    assert.equal(view.polls('job-9'), 2, 'the lookup, then the first poll');
  });

  it('Scenario: Given a lookup in flight, when another import is followed first, then the late lookup is dropped', async () => {
    const view = await page({ history: [job('job-2', 'triaging')] });
    view.emit('threatlint:scan-import-follow', { id: 'job-9' });
    await settle(2);
    view.emit('threatlint:scan-import-follow', { id: 'job-2' });
    await view.answer('/api/scan-import/job-9', job('job-9', 'parsing'));
    assert.equal(view.node('scanimport-job-title').textContent, 'job-2.json');
  });

  it('Scenario: Given scan-import-follow details without a well-formed import id, when they arrive, then nothing is followed or requested', async () => {
    const view = await page();
    view.node('scanimport-job').hidden = true;
    const before = view.requests.length;
    for (const detail of [null, {}, { id: 7 }, { id: '' }, { id: '../../session' }, 'job-1'])
      view.emit('threatlint:scan-import-follow', detail);
    await settle(4);
    assert.equal(view.requests.length, before);
    assert.equal(view.node('scanimport-job').hidden, true);
  });
});
