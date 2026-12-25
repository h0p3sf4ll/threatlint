'use strict';

/**
 * Feature tests for Finding triage's review sets (web/public/workbench-review-sets.js) over the
 * real run views (fpreview-run.js for ServiceNow, scanner-run.js for DefectDojo and SonarQube)
 * and the page's static elements: ServiceNow, DefectDojo, SonarQube and report sets side by side,
 * each set's events in its own view, the list rendered from the Workbench's summaries, per-set
 * Stop and Dismiss, posting a reviewed finding from its set, this session's stored sets, and the
 * shell's routing of the runner's messages to the module.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  createDocument,
  createStorage,
  descendants,
  idsFromIndexHtml,
  loadWithKernel,
  plain,
  publicSource,
  settle,
} = require('./helpers/dom.cjs');
const { bootShell } = require('./helpers/shell-fixture.cjs');

const INDEX_KEY = 'threatlint.fpreview.runs.v2';
const LOG = runId => `threatlint.fpreview.run.v2.${runId}`;
const V1_KEY = 'threatlint.fpreview.run.v1';
const DISMISSED_KEY = 'threatlint.reviewsets.dismissed.v1';
const T0 = Date.parse('2026-12-11T09:00:00.000Z');
const at = minutes => new Date(T0 + minutes * 60_000).toISOString();

/**
 * One Finding triage page as the shell starts it (wired, this session's sets restored): the
 * module over recording shell fakes, with the run view loaded.
 * options: session / local (Maps behind the profile's stores), review (false for a viewer),
 * connected, reports (GET /api/scan-import answer, or a function returning it), quota (the session
 * store refuses run logs), confirm (window.confirm), stacked (the one-column layout matches).
 */
function page(options = {}) {
  const document = createDocument({ ids: idsFromIndexHtml(), autoCreate: true });
  const session = options.session || new Map();
  const local = options.local || new Map();
  const sessionStore = createStorage(session);
  if (options.quota) {
    const setItem = sessionStore.setItem;
    sessionStore.setItem = (key, value) => {
      if (key.startsWith('threatlint.fpreview.run.v2.') && options.quota(key, session)) {
        throw Object.assign(new Error('quota'), { name: 'QuotaExceededError' });
      }
      setItem(key, value);
    };
  }
  const timers = [];
  // scanners.js's confirmed dialog, recorded: a set's view hands it each finding to post.
  const posts = [];
  const window = {
    ThreatlintProfile: {
      sessionStorage: sessionStore,
      storage: createStorage(local),
      permissions: { review: options.review !== false },
    },
    ThreatlintScanners: { post: post => posts.push(post) },
    ...(options.confirm ? { confirm: options.confirm } : {}),
    ...(options.stacked !== undefined
      ? { matchMedia: query => ({ matches: options.stacked && query === '(max-width: 1000px)' }) }
      : {}),
  };
  // Saves (200 ms) run at once; the 15 s start timeout is recorded for the test to fire.
  const setTimeout = (action, delay) => {
    if (delay >= 1000) return timers.push({ action, delay });
    action();
    return 0;
  };
  const context = loadWithKernel('fpreview-run.js', {
    document,
    window,
    URL,
    Event,
    CustomEvent: DetailEvent,
    setTimeout,
    clearTimeout() {},
    console,
  });
  loadWithKernel('scanner-run.js', context);
  loadWithKernel('workbench-review-sets.js', context);
  const sent = [];
  const requests = [];
  const toasts = [];
  const views = [];
  const follows = [];
  const replies = [];
  const shown = [];
  document.addEventListener('threatlint:scan-import-follow', event => follows.push(event.detail));
  document.addEventListener('threatlint:scanner-set-reply', event => replies.push(event.detail));
  document.addEventListener('threatlint:show-findings', event => shown.push(event.detail));
  const state = {
    connected: options.connected !== false,
    ws: {
      readyState: options.connected === false ? 3 : 1,
      send: message => sent.push(JSON.parse(message)),
    },
    preferences: { snowInstance: 'https://contoso.service-now.com' },
  };
  const shell = {
    $: id => document.getElementById(id),
    state,
    profile: window.ThreatlintProfile,
    request: async (url, init = {}) => {
      requests.push([init.method || 'GET', url]);
      if (url === '/api/scan-import')
        return typeof options.reports === 'function' ? options.reports() : options.reports || [];
      return options.answers?.[url] ?? {};
    },
    toast: (message, error) => toasts.push({ message, error: !!error }),
    showView: view => views.push(view),
  };
  const env = { window, document, setTimeout, clearTimeout() {} };
  const sets = window.ThreatlintWorkbenchReviewSets.createReviewSets(env, shell);
  // As the shell does: wire, then show this session's sets before the socket opens.
  sets.wireReviewSets();
  sets.restoreReviewSets();
  const node = id => document.getElementById(id);
  const rows = id => node(id).children;
  const row = key =>
    [...rows('review-sets-running'), ...rows('review-sets-finished')].find(
      item => item.querySelector('.review-set-title').textContent === key,
    );
  return {
    document,
    window,
    session,
    local,
    sent,
    requests,
    toasts,
    views,
    follows,
    replies,
    shown,
    posts,
    timers,
    state,
    sets,
    node,
    row,
    receive: event => sets.handleReviewSetEvent(event),
    titles: id => rows(id).map(item => item.querySelector('.review-set-title').textContent),
    pane: () => node('fpreview-results').firstChild,
    status: () => node('review-sets-status').textContent,
  };
}

/** A ServiceNow set's summary as the Workbench sends it. */
function summary(runId, seq, fields = {}) {
  return {
    runId,
    seq,
    label: '',
    // As the Workbench names a set: its number, then the name a user gave it.
    name: fields.label ? `Set ${seq} · ${fields.label}` : `Set ${seq}`,
    kind: 'servicenow',
    origin: 'page',
    status: 'running',
    active: true,
    createdAt: at(seq),
    finishedAt: null,
    input: { avits: 2, sctasks: 0, issts: 0 },
    preview: ['AVIT0000001', 'AVIT0000002'],
    total: 2,
    done: 0,
    results: { closed: 0, noted: 0, blocked: 0, error: 0, skipped: 0 },
    groups: { total: 0, done: 0 },
    shared: 0,
    execution: { maxConcurrency: 3 },
    model: 'fixture-model',
    error: null,
    ...fields,
  };
}
const start = (runId, seq, avits, fields = {}) => ({
  type: 'fp_run_start',
  at: at(seq),
  runId,
  seq,
  label: '',
  origin: 'page',
  avits,
  sctasks: [],
  issts: [],
  execution: { maxConcurrency: 3 },
  ...fields,
});
const item = (runId, avit, stage, fields = {}) => ({
  type: 'avit_item',
  at: at(5),
  runId,
  avit,
  stage,
  ...fields,
});
const done = (runId, avit, result, fields = {}) =>
  item(runId, avit, 'done', { done: true, result, ...fields });

/** A DefectDojo (kind dojo) or SonarQube (kind sonar) set's summary as the Workbench sends it. */
function scannerSummary(runId, seq, kind, fields = {}) {
  return {
    runId,
    seq,
    label: '',
    // As the Workbench names a set: its number, then the name a user gave it.
    name: fields.label ? `Set ${seq} · ${fields.label}` : `Set ${seq}`,
    kind,
    origin: 'page',
    status: 'running',
    active: true,
    createdAt: at(seq),
    finishedAt: null,
    input: { references: 2, filter: false },
    preview: ['123', 'DOJO-124'],
    total: 2,
    done: 0,
    results: { falsePositive: 0, truePositive: 0, ambiguous: 0, error: 0, skipped: 0 },
    shared: 0,
    execution: { maxConcurrency: 2 },
    model: 'fixture-model',
    error: null,
    ...fields,
  };
}
const scannerStart = (runId, seq, tool, references, fields = {}) => ({
  type: 'scanner_run_start',
  at: at(seq),
  runId,
  seq,
  label: '',
  origin: 'page',
  tool,
  references,
  filter: false,
  model: 'fixture-model',
  execution: { maxConcurrency: 2 },
  ...fields,
});
/** A finding's final scanner_item: reviewed, with its saved report's metadata. */
const finding = (runId, tool, reference, disposition, fields = {}) => ({
  type: 'scanner_item',
  at: at(5),
  runId,
  tool,
  reference,
  stage: 'reported',
  disposition,
  done: true,
  detail: `Report saved to Findings. Nothing was posted to ${{ dojo: 'DefectDojo', sonar: 'SonarQube' }[tool]}.`,
  report: {
    id: `rep-${reference}`,
    sessionId: 's1',
    previewUrl: `/api/report/s1/appsec-findings-reviewer/${reference}/json`,
    pdfUrl: `/api/report/s1/appsec-findings-reviewer/${reference}/pdf`,
    findings: [{ title: 'A finding the stored log leaves out' }],
  },
  ...fields,
});

/** Two sets running side by side, as a page attached to the Workbench sees them. */
function twoRunning(f) {
  f.receive({
    type: 'avit_runs',
    runs: [summary('r-1', 1), summary('r-2', 2, { label: 'Payments' })],
    limits: { sets: 4, slots: 8 },
  });
  f.receive(start('r-1', 1, ['AVIT0000001', 'AVIT0000002']));
  f.receive(start('r-2', 2, ['AVIT0000003'], { label: 'Payments' }));
}

describe('Feature: each review set has its own view, and only the selected one is shown', () => {
  it('Scenario: Given two running sets, when their events interleave, then each lands in its own view and switching shows the other', () => {
    const f = page();
    twoRunning(f);
    f.receive(item('r-1', 'AVIT0000001', 'triage'));
    f.receive(done('r-2', 'AVIT0000003', 'closed'));
    f.receive(done('r-1', 'AVIT0000002', 'noted'));
    assert.equal(f.pane(), null, 'the form shows until a set is chosen');
    assert.equal(f.node('review-set-new').hidden, false);
    assert.equal(f.node('fpreview-results').hidden, true);

    f.row('Set 1').querySelector('.review-set-main').click();
    const first = f.pane();
    assert.equal(f.node('review-set-new').hidden, true);
    assert.equal(f.node('fpreview-results').hidden, false);
    assert.equal(first.querySelector('#fpreview-run-title').textContent, 'Set 1');
    assert.deepEqual(
      [...first.querySelectorAll('.avit-card')].map(card => card.id),
      ['avit-AVIT0000001', 'avit-AVIT0000002'],
    );
    assert.equal(first.querySelector('#avit-AVIT0000002').dataset.result, 'noted');
    assert.equal(
      f.row('Set 1').querySelector('.review-set-main').getAttribute('aria-current'),
      'true',
    );

    f.row('Set 2 · Payments').querySelector('.review-set-main').click();
    const second = f.pane();
    assert.notEqual(second, first);
    assert.equal(f.node('fpreview-results').children.length, 1, 'one view is mounted at a time');
    assert.equal(second.querySelector('#fpreview-run-title').textContent, 'Set 2 · Payments');
    assert.deepEqual(
      [...second.querySelectorAll('.avit-card')].map(card => card.id),
      ['avit-AVIT0000003'],
    );
    assert.equal(
      f.row('Set 1').querySelector('.review-set-main').getAttribute('aria-current'),
      null,
    );

    // The detached view kept applying its set's events.
    f.receive(done('r-1', 'AVIT0000001', 'closed'));
    assert.equal(first.querySelector('#avit-AVIT0000001').dataset.result, 'closed');
    assert.equal(f.pane(), second);

    f.node('review-sets-new').click();
    assert.equal(f.node('review-set-new').hidden, false);
    assert.equal(f.node('fpreview-results').children.length, 0);
    assert.equal(f.node('review-sets-new').getAttribute('aria-current'), 'true');
    assert.equal(f.document.activeElement, f.node('triage-source'));
  });

  it('Scenario: Given a record another set reviewed, when its mirrored result arrives, then the card names that set', () => {
    const f = page();
    twoRunning(f);
    f.receive(
      item('r-2', 'AVIT0000003', 'queued', {
        waitingOn: { runId: 'r-1', name: 'Set 1' },
        detail: 'Being reviewed in Set 1; this set will use that result',
      }),
    );
    f.receive(
      done('r-2', 'AVIT0000003', 'closed', { sharedFrom: { runId: 'r-1', name: 'Set 1' } }),
    );
    f.row('Set 2 · Payments').querySelector('.review-set-main').click();
    const card = f.pane().querySelector('#avit-AVIT0000003');
    assert.equal(card.querySelector('.fp-shared').textContent, 'Result from Set 1');
    assert.match(card.querySelector('.fp-history-list').textContent, /Being reviewed in Set 1/);
  });
});

describe('Feature: a new set starts while others run', () => {
  it('Scenario: Given a running set, when another starts, then only the start button waits, an overlap is noted, and the new set is selected and announced', () => {
    const f = page();
    twoRunning(f);
    f.node('fpreview-avits').value = 'AVIT0000002 AVIT0000009';
    f.node('fpreview-label').value = 'Retest';
    const requestId = f.sets.beginReviewSet(['AVIT0000002', 'AVIT0000009']);
    assert.match(requestId, /^set-/);
    assert.equal(f.node('fpreview-start').disabled, true);
    assert.equal(f.node('fpreview-start').textContent, 'Starting…');
    assert.equal(f.node('fpreview-avits').disabled, false);
    assert.equal(
      f.node('fpreview-overlap').textContent,
      "AVIT0000002 is already in Set 1; this set will use that set's result.",
    );
    // A polite note, not an alert: the start goes ahead and the Workbench shares the result.
    assert.match(
      publicSource('index.html'),
      /class="[^"]*fpreview-overlap"\s+id="fpreview-overlap"\s+role="status"/,
    );

    // Another page's answer is not this one's.
    f.receive({ type: 'avit_run_created', requestId: 'set-elsewhere', runId: 'r-x' });
    assert.equal(f.node('fpreview-start').disabled, true);

    f.receive({
      type: 'avit_run_update',
      run: summary('r-3', 3, { label: 'Retest' }),
    });
    f.receive(start('r-3', 3, ['AVIT0000002', 'AVIT0000009'], { label: 'Retest' }));
    f.receive({ type: 'avit_run_created', requestId, runId: 'r-3' });
    assert.equal(f.node('fpreview-start').disabled, false);
    assert.equal(f.node('fpreview-start').textContent, 'Start review set');
    assert.equal(f.node('fpreview-avits').value, '');
    assert.equal(f.node('fpreview-label').value, '');
    assert.equal(f.node('fpreview-overlap').textContent, '');
    assert.equal(
      f.status(),
      "Set 3 · Retest started. AVIT0000002 is already in Set 1; this set will use that set's result.",
    );
    assert.equal(f.pane().querySelector('#fpreview-run-title').textContent, 'Set 3 · Retest');
    assert.deepEqual(f.titles('review-sets-running'), [
      'Set 3 · Retest',
      'Set 2 · Payments',
      'Set 1',
    ]);
  });

  it('Scenario: Given a start the Workbench refuses, when its error names the request, then the form says why and no set changes', () => {
    const f = page();
    twoRunning(f);
    const requestId = f.sets.beginReviewSet(['AVIT0000009']);
    f.receive({
      type: 'avit_batch_error',
      requestId,
      code: 'set_limit',
      message: '4 review sets are already running, the most this Workbench runs at once.',
    });
    assert.equal(f.node('fpreview-start').disabled, false);
    assert.match(f.node('fpreview-error').textContent, /4 review sets are already running/);
    assert.deepEqual(f.titles('review-sets-running'), ['Set 2 · Payments', 'Set 1']);

    // A set's own failure carries its runId and goes to that set, not to the form.
    f.node('fpreview-error').textContent = '';
    f.receive({ type: 'avit_batch_error', runId: 'r-1', at: at(9), message: 'ServiceNow refused' });
    assert.equal(f.node('fpreview-error').textContent, '');
    f.row('Set 1').querySelector('.review-set-main').click();
    assert.equal(f.pane().querySelector('#fpreview-run-status').textContent, 'Did not start');
  });

  it('Scenario: Given a start nobody answers, when 15 seconds pass, then the button is free again', () => {
    const f = page();
    f.sets.beginReviewSet(['AVIT0000009']);
    const timeout = f.timers.find(timer => timer.delay === 15_000);
    timeout.action();
    assert.equal(f.node('fpreview-start').disabled, false);
    assert.match(f.node('fpreview-error').textContent, /has not confirmed the new set/);
  });
});

describe('Feature: Stop and Dismiss act on one set', () => {
  it('Scenario: Given two running sets, when one row is stopped, then only that set is cancelled and its Stop waits', () => {
    const f = page();
    twoRunning(f);
    const stop = f.row('Set 2 · Payments').querySelector('.review-set-actions').children[0];
    assert.equal(stop.getAttribute('aria-label'), 'Stop Set 2 · Payments');
    stop.click();
    assert.deepEqual(f.sent, [{ action: 'avit_batch_cancel', runId: 'r-2' }]);
    // Waiting, yet focusable: aria-disabled, as a focused button that turns disabled drops focus.
    assert.equal(stop.getAttribute('aria-disabled'), 'true');
    assert.equal(stop.disabled, false);
    assert.equal(stop.textContent, 'Stopping…');
    stop.click();
    assert.equal(f.sent.length, 1, 'a second press while stopping sends nothing');
    const other = f.row('Set 1').querySelector('.review-set-actions').children[0];
    assert.equal(other.getAttribute('aria-disabled'), null);

    // Away from Finding triage the news is a toast, and the list's status line stays quiet.
    f.receive({ type: 'avit_batch_cancel_ack', runId: 'r-2', accepted: true });
    assert.match(f.toasts.at(-1).message, /^Stopping Set 2 · Payments\. .*may finish/);
    assert.equal(f.status(), '');
    f.receive({
      type: 'avit_run_update',
      run: summary('r-2', 2, { label: 'Payments', status: 'stopping' }),
    });
    assert.equal(
      f.row('Set 2 · Payments').querySelector('.operations-pill').textContent,
      'Stopping',
    );
    f.receive({
      type: 'avit_run_update',
      run: summary('r-2', 2, {
        label: 'Payments',
        status: 'cancelled',
        active: false,
        done: 1,
        results: { closed: 1, noted: 0, blocked: 0, error: 0, skipped: 0 },
      }),
    });
    assert.deepEqual(f.titles('review-sets-running'), ['Set 1']);
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 2 · Payments']);
    assert.equal(f.toasts.at(-1).message, 'Set 2 · Payments stopped · 1 closed · 0 noted');
    assert.equal(f.status(), 'Set 2 · Payments is stopping.');

    // The header of the selected set stops it too.
    f.row('Set 1').querySelector('.review-set-main').click();
    f.pane().querySelector('.fp-run-stop').click();
    assert.deepEqual(f.sent.at(-1), { action: 'avit_batch_cancel', runId: 'r-1' });
  });

  it('Scenario: Given a finished set, when it is dismissed, then the Workbench is told, its log is gone and focus moves to a neighbour', () => {
    const f = page();
    twoRunning(f);
    for (const [runId, seq] of [
      ['r-1', 1],
      ['r-2', 2],
    ])
      f.receive({
        type: 'avit_run_update',
        run: summary(runId, seq, { status: 'complete', active: false, done: 2 }),
      });
    assert.ok(f.session.has(LOG('r-1')));
    const dismiss = f.row('Set 1').querySelector('.review-set-actions').children[1];
    assert.equal(dismiss.hidden, false);
    assert.equal(dismiss.getAttribute('aria-label'), 'Dismiss Set 1');
    dismiss.focus();
    dismiss.click();
    assert.deepEqual(f.sent.at(-1), { action: 'avit_run_dismiss', runId: 'r-1' });
    assert.equal(f.session.has(LOG('r-1')), false);
    assert.deepEqual(
      JSON.parse(f.session.get(INDEX_KEY)).map(entry => entry.runId),
      ['r-2'],
    );
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 2']);
    assert.equal(
      f.document.activeElement,
      f.row('Set 2').querySelector('.review-set-main'),
      'focus lands on the remaining row',
    );

    f.node('review-sets-clear').click();
    assert.deepEqual(f.sent.at(-1), { action: 'avit_run_dismiss', runId: 'r-2' });
    assert.equal(f.node('review-sets-finished-group').hidden, true);
    assert.equal(f.node('review-sets-empty').hidden, false);
    assert.equal(f.status(), '1 finished review set cleared.');
  });

  it('Scenario: Given a viewer, when sets run and finish, then no Stop, Dismiss or Clear finished is offered', () => {
    const f = page({ review: false });
    twoRunning(f);
    f.receive({
      type: 'avit_run_update',
      run: summary('r-1', 1, { status: 'complete', active: false }),
    });
    for (const title of ['Set 1', 'Set 2 · Payments']) {
      const [stop, dismiss] = f.row(title).querySelector('.review-set-actions').children;
      assert.equal(stop.hidden, true, title);
      assert.equal(dismiss.hidden, true, title);
    }
    assert.equal(f.node('review-sets-clear').hidden, true);
    f.row('Set 2 · Payments').querySelector('.review-set-main').click();
    assert.equal(f.pane().querySelector('.fp-run-stop'), null);
  });
});

describe('Feature: the list renders from the Workbench summaries', () => {
  it('Scenario: Given summaries, when they change, then rows keep running sets first, newest first, with counts, pill and progress', () => {
    const f = page();
    f.receive({
      type: 'avit_runs',
      runs: [
        summary('r-1', 1, { status: 'complete', active: false, done: 2 }),
        summary('r-2', 2, {
          status: 'expanding',
          total: null,
          input: { avits: 0, sctasks: 1, issts: 0 },
          preview: ['SCTASK0000001'],
          groups: { total: 1, done: 0 },
        }),
        summary('r-3', 3, {
          label: 'Payments',
          total: 40,
          done: 12,
          input: { avits: 40, sctasks: 0, issts: 0 },
          preview: ['AVIT0000001', 'AVIT0000002', 'AVIT0000003'],
          results: { closed: 9, noted: 2, blocked: 0, error: 1, skipped: 0 },
        }),
      ],
      limits: { sets: 4, slots: 8 },
    });
    assert.deepEqual(f.titles('review-sets-running'), ['Set 3 · Payments', 'Set 2']);
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 1']);
    const payments = f.row('Set 3 · Payments');
    assert.equal(payments.dataset.status, 'running');
    assert.equal(payments.dataset.kind, 'servicenow');
    // In its own case for assistive technology; styles.css shows it in capitals.
    assert.equal(payments.querySelector('.operations-pill').textContent, 'Reviewing');
    assert.equal(
      payments.querySelector('.operations-pill').className,
      'operations-pill is-running',
    );
    assert.equal(
      payments.querySelector('.review-set-counts').textContent,
      '12 / 40 · 9 closed · 2 noted · 1 error',
    );
    assert.match(
      payments.querySelector('.review-set-meta').textContent,
      /^AVIT0000001, AVIT0000002, AVIT0000003 \+37 more · started /,
    );
    assert.equal(payments.querySelector('.seg-closed').style.width, '22.5%');
    assert.equal(
      payments.querySelector('.review-set-progress').getAttribute('aria-hidden'),
      'true',
    );
    const expanding = f.row('Set 2');
    assert.equal(expanding.querySelector('.review-set-counts').textContent, 'Reading 1 task…');
    assert.equal(
      expanding.querySelector('.review-set-progress').classList.contains('indeterminate'),
      true,
    );
    assert.equal(f.row('Set 1').querySelector('.operations-pill').className, 'operations-pill');
    assert.equal(f.node('review-sets-running-count').textContent, '2');
    assert.equal(
      f.node('review-sets-limits').textContent,
      '2 of 4 ServiceNow, DefectDojo and SonarQube sets running · 8 review slots shared by all sets',
    );
    assert.match(f.node('fpreview-concurrency-note').textContent, /share 8 review slots/);

    // A summary update repaints the same row in place.
    const element = f.row('Set 3 · Payments');
    f.receive({
      type: 'avit_run_update',
      run: summary('r-3', 3, {
        label: 'Payments',
        total: 40,
        done: 40,
        status: 'complete',
        active: false,
        results: { closed: 30, noted: 9, blocked: 0, error: 1, skipped: 0 },
      }),
    });
    assert.equal(f.row('Set 3 · Payments'), element);
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 3 · Payments', 'Set 1']);
    assert.deepEqual(f.toasts.at(-1), {
      message: 'Set 3 · Payments complete · 30 closed · 9 noted · 1 error',
      error: false,
    });

    f.receive({ type: 'avit_run_removed', runId: 'r-1' });
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 3 · Payments']);
  });

  it('Scenario: Given running sets and live reports, when the list changes, then the nav count follows them and hides at zero', () => {
    const f = page();
    const count = f.node('fpreview-nav-count');
    twoRunning(f);
    f.receive({
      type: 'scan_import_update',
      id: 'imp-1',
      status: 'triaging',
      detail: 'Triaging 4 findings',
      scanImport: { id: 'imp-1', source: 'invicti', filename: 'shop-scan.pdf', createdAt: T0 },
    });
    assert.equal(count.hidden, false);
    assert.equal(count.textContent, '3');
    assert.equal(count.getAttribute('aria-label'), '3 review sets running');
    for (const [runId, seq] of [
      ['r-1', 1],
      ['r-2', 2],
    ])
      f.receive({
        type: 'avit_run_update',
        run: summary(runId, seq, { status: 'complete', active: false }),
      });
    f.receive({ type: 'scan_import_update', id: 'imp-1', status: 'done', detail: '' });
    assert.equal(count.hidden, true);
    assert.equal(count.textContent, '0');
  });

  it('Scenario: Given sets the page knows only from their events, when a set’s name is another set’s number, then its row and controls still say its own number', () => {
    const f = page();
    f.receive(start('r-7', 7, ['AVIT0000001'], { label: 'Set 1' }));
    f.receive(scannerStart('d-8', 8, 'dojo', ['123'], { label: 'Nightly' }));
    f.receive(scannerStart('d-9', 9, 'dojo', ['124']));
    assert.deepEqual(f.titles('review-sets-running'), [
      'Set 9',
      'Set 8 · Nightly',
      'Set 7 · Set 1',
    ]);
    assert.equal(
      f
        .row('Set 7 · Set 1')
        .querySelector('.review-set-actions')
        .children[0].getAttribute('aria-label'),
      'Stop Set 7 · Set 1',
    );
  });
});

describe('Feature: this session keeps each set, and a restart marks running ones interrupted', () => {
  it('Scenario: Given stored sets, when the page loads, then rows and views come back before the Workbench answers, with the last selection', () => {
    const first = page();
    twoRunning(first);
    first.receive(done('r-1', 'AVIT0000001', 'closed'));
    first.row('Set 1').querySelector('.review-set-main').click();
    assert.deepEqual(
      JSON.parse(first.session.get(INDEX_KEY)).map(entry => [entry.runId, entry.name]),
      [
        ['r-2', 'Set 2 · Payments'],
        ['r-1', 'Set 1'],
      ],
    );

    const f = page({ session: first.session });
    assert.deepEqual(f.titles('review-sets-running'), ['Set 2 · Payments', 'Set 1']);
    assert.equal(f.pane().querySelector('#avit-AVIT0000001').dataset.result, 'closed');
    assert.equal(f.sent.length, 0, 'nothing is asked before the Workbench lists its sets');
  });

  it('Scenario: Given a v1 log of the single run, when the page loads, then it becomes one stored set and the v1 key is removed', () => {
    const session = new Map([
      [
        V1_KEY,
        JSON.stringify([
          start('old-run', 1, ['AVIT0000001']),
          done('old-run', 'AVIT0000001', 'closed'),
          { type: 'avit_batch_complete', at: at(6), runId: 'old-run' },
        ]),
      ],
    ]);
    const f = page({ session });
    assert.equal(session.has(V1_KEY), false);
    assert.ok(session.has(LOG('old-run')));
    assert.deepEqual(
      JSON.parse(session.get(INDEX_KEY)).map(entry => [entry.runId, entry.status]),
      [['old-run', 'complete']],
    );
    assert.deepEqual(f.titles('review-sets-finished'), ['Earlier review set']);
    // The Workbench no longer knows it: it stays from storage until it is dismissed.
    f.receive({ type: 'avit_runs', runs: [], limits: { sets: 4, slots: 8 } });
    assert.deepEqual(f.titles('review-sets-finished'), ['Earlier review set']);
  });

  it('Scenario: Given a set this page showed running, when the restarted Workbench does not list it, then it is marked interrupted and announced', () => {
    const first = page();
    twoRunning(first);
    first.receive(done('r-1', 'AVIT0000001', 'closed'));
    const f = page({ session: first.session });
    f.receive({
      type: 'avit_runs',
      runs: [summary('r-2', 2, { label: 'Payments' })],
      limits: { sets: 4, slots: 8 },
    });
    const interrupted = f.row('Set 1');
    assert.equal(interrupted.dataset.status, 'interrupted');
    assert.equal(
      interrupted.querySelector('.operations-pill').className,
      'operations-pill is-failed',
    );
    assert.equal(f.status(), 'Set 1 was interrupted when the Workbench restarted.');
    assert.deepEqual(f.titles('review-sets-running'), ['Set 2 · Payments']);
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 1']);
  });

  it('Scenario: Given a stored running set the Workbench lists as finished, when the list arrives, then its final log is fetched', () => {
    const first = page();
    twoRunning(first);
    const f = page({ session: first.session });
    f.receive({
      type: 'avit_runs',
      runs: [
        summary('r-1', 1, { status: 'complete', active: false, done: 2 }),
        summary('r-2', 2, { label: 'Payments' }),
      ],
      limits: { sets: 4, slots: 8 },
    });
    assert.deepEqual(f.sent, [{ action: 'avit_batch_attach', runId: 'r-1' }]);
    f.receive({
      type: 'avit_batch_replay',
      runId: 'r-1',
      active: false,
      events: [
        start('r-1', 1, ['AVIT0000001', 'AVIT0000002']),
        done('r-1', 'AVIT0000001', 'closed'),
        done('r-1', 'AVIT0000002', 'noted'),
        { type: 'avit_batch_complete', at: at(7), runId: 'r-1' },
      ],
    });
    f.row('Set 1').querySelector('.review-set-main').click();
    assert.equal(f.pane().querySelector('#avit-AVIT0000002').dataset.result, 'noted');
  });

  it('Scenario: Given a finished set from before this session, when it is selected, then its log is asked for once and shown when it comes', () => {
    const f = page();
    f.receive({
      type: 'avit_runs',
      runs: [summary('r-7', 7, { status: 'complete', active: false, done: 2 })],
      limits: { sets: 4, slots: 8 },
    });
    f.row('Set 7').querySelector('.review-set-main').click();
    assert.match(f.pane().textContent, /Loading the history of Set 7/);
    f.row('Set 7').querySelector('.review-set-main').click();
    assert.deepEqual(f.sent, [{ action: 'avit_batch_attach', runId: 'r-7' }]);
    f.receive({
      type: 'avit_batch_replay',
      runId: 'r-7',
      active: false,
      events: [start('r-7', 7, ['AVIT0000001']), done('r-7', 'AVIT0000001', 'closed')],
    });
    assert.equal(f.pane().querySelector('#avit-AVIT0000001').dataset.result, 'closed');
  });

  it('Scenario: Given a finished set the Workbench has since dropped, when its log is asked for, then the set leaves the list once and the form shows', () => {
    const f = page();
    f.receive({
      type: 'avit_runs',
      runs: [summary('r-7', 7, { status: 'complete', active: false, done: 2 })],
      limits: { sets: 4, slots: 8 },
    });
    f.row('Set 7').querySelector('.review-set-main').click();
    f.receive({
      type: 'avit_batch_replay',
      runId: 'r-7',
      active: false,
      events: [],
      missing: true,
    });
    assert.deepEqual(f.sent, [{ action: 'avit_batch_attach', runId: 'r-7' }]);
    assert.deepEqual(f.titles('review-sets-finished'), []);
    assert.equal(f.node('review-set-new').hidden, false);
    // An answer that names no set is not one this page asked for.
    f.receive({ type: 'avit_batch_replay', runId: null, active: false, events: [] });
    assert.equal(f.node('review-sets-empty').hidden, false);
  });

  it('Scenario: Given more than eight stored sets, when another is stored, then the oldest finished set is evicted first', () => {
    const f = page();
    const runs = [];
    for (let seq = 1; seq <= 9; seq++) {
      const finished = seq !== 1;
      runs.push(summary(`r-${seq}`, seq, finished ? { status: 'complete', active: false } : {}));
    }
    f.receive({ type: 'avit_runs', runs, limits: { sets: 4, slots: 8 } });
    for (let seq = 1; seq <= 9; seq++) f.receive(start(`r-${seq}`, seq, ['AVIT0000001']));
    const index = JSON.parse(f.session.get(INDEX_KEY)).map(entry => entry.runId);
    assert.equal(index.length, 8);
    assert.equal(index.includes('r-1'), true, 'the oldest set is running, so it stays');
    assert.equal(index.includes('r-2'), false, 'the oldest finished set goes');
    assert.equal(f.session.has(LOG('r-2')), false);
    assert.ok(f.row('Set 2'), 'an evicted set stays on the page until it is dismissed');
  });

  it('Scenario: Given a full session store, when a set cannot save its log, then the oldest finished set makes room and the save is tried again', () => {
    let full = true;
    const f = page({ quota: key => full && key === LOG('r-3') && !(full = false) });
    f.receive({
      type: 'avit_runs',
      runs: [
        summary('r-1', 1, { status: 'complete', active: false }),
        summary('r-2', 2, { status: 'complete', active: false }),
        summary('r-3', 3),
      ],
      limits: { sets: 4, slots: 8 },
    });
    f.receive(start('r-1', 1, ['AVIT0000001']));
    f.receive(start('r-2', 2, ['AVIT0000002']));
    f.receive(start('r-3', 3, ['AVIT0000003']));
    assert.equal(f.session.has(LOG('r-1')), false, 'the oldest finished log made room');
    assert.ok(f.session.has(LOG('r-2')));
    assert.ok(f.session.has(LOG('r-3')), 'the retried save landed');
  });
});

describe('Feature: DefectDojo and SonarQube sets sit beside ServiceNow sets', () => {
  /** A ServiceNow set, a DefectDojo set and a SonarQube set searching by filter, all running. */
  function threeKinds(f) {
    f.receive({ type: 'avit_runs', runs: [summary('r-1', 1)], limits: { sets: 4, slots: 8 } });
    f.receive({
      type: 'scanner_runs',
      runs: [
        scannerSummary('d-2', 2, 'dojo', {
          label: 'Payments',
          total: 40,
          done: 12,
          input: { references: 40, filter: false },
          preview: ['101', '102', '103'],
          results: { falsePositive: 5, truePositive: 3, ambiguous: 3, error: 1, skipped: 0 },
        }),
        scannerSummary('s-3', 3, 'sonar', {
          status: 'searching',
          total: null,
          input: { references: 0, filter: true },
          preview: ['filter'],
        }),
      ],
      limits: { sets: 4, slots: 8 },
    });
  }

  it('Scenario: Given ServiceNow, DefectDojo and SonarQube sets, when the Workbench lists them, then each has a row with its monogram, counts and progress, and the set limit counts all three', () => {
    const f = page();
    threeKinds(f);
    assert.deepEqual(f.titles('review-sets-running'), ['Set 3', 'Set 2 · Payments', 'Set 1']);
    const dojo = f.row('Set 2 · Payments');
    assert.equal(dojo.dataset.kind, 'dojo');
    assert.equal(dojo.querySelector('.review-set-monogram').textContent, 'DD');
    assert.equal(dojo.querySelector('.operations-pill').textContent, 'Reviewing');
    assert.equal(
      dojo.querySelector('.review-set-counts').textContent,
      '12 / 40 · 5 false positive · 3 true positive · 3 ambiguous · 1 error',
    );
    assert.match(
      dojo.querySelector('.review-set-meta').textContent,
      /^DefectDojo · 101, 102, 103 \+37 more · started /,
    );
    assert.deepEqual(
      dojo.querySelector('.review-set-progress').children.map(segment => segment.className),
      [
        'fp-progress-seg seg-false-positive',
        'fp-progress-seg seg-true-positive',
        'fp-progress-seg seg-ambiguous',
        'fp-progress-seg seg-error',
        'fp-progress-seg seg-skipped',
      ],
    );
    assert.equal(dojo.querySelector('.seg-false-positive').style.width, '12.5%');
    const sonar = f.row('Set 3');
    assert.equal(sonar.dataset.kind, 'sonar');
    assert.equal(sonar.querySelector('.review-set-monogram').textContent, 'SQ');
    assert.equal(sonar.querySelector('.operations-pill').textContent, 'Searching');
    assert.equal(sonar.querySelector('.review-set-counts').textContent, 'Searching SonarQube…');
    assert.match(sonar.querySelector('.review-set-meta').textContent, /^SonarQube · by filter · /);
    assert.equal(
      sonar.querySelector('.review-set-progress').classList.contains('indeterminate'),
      true,
    );
    assert.equal(f.row('Set 1').querySelector('.review-set-monogram').textContent, 'SN');
    assert.equal(f.node('fpreview-nav-count').textContent, '3');
    assert.equal(
      f.node('review-sets-limits').textContent,
      '3 of 4 ServiceNow, DefectDojo and SonarQube sets running · 8 review slots shared by all sets',
    );

    // Each list speaks for its own kinds only: the scanner list leaves the ServiceNow set be.
    f.receive({
      type: 'scanner_runs',
      runs: [scannerSummary('s-3', 3, 'sonar', { status: 'searching', total: null })],
      limits: { sets: 4, slots: 8 },
    });
    assert.deepEqual(f.titles('review-sets-running'), ['Set 3', 'Set 1']);

    f.receive({
      type: 'scanner_run_update',
      run: scannerSummary('s-3', 3, 'sonar', {
        status: 'complete',
        active: false,
        total: 3,
        done: 3,
        results: { falsePositive: 2, truePositive: 1, ambiguous: 0, error: 0, skipped: 0 },
      }),
    });
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 3']);
    assert.deepEqual(f.toasts.at(-1), {
      message: 'Set 3 · SonarQube complete · 2 false positive · 1 true positive',
      error: false,
    });
    // A toast away from Finding triage; the list's status line is hidden there.
    assert.equal(f.status(), '');
  });

  it('Scenario: Given a running DefectDojo set, when it is selected, then its view shows each finding with its report actions and keeps applying events while detached', () => {
    const f = page();
    f.receive({
      type: 'scanner_runs',
      runs: [scannerSummary('d-1', 1, 'dojo')],
      limits: { sets: 4, slots: 8 },
    });
    f.receive(scannerStart('d-1', 1, 'dojo', ['123', 'DOJO-124']));
    f.receive({
      type: 'scanner_batch_start',
      at: at(2),
      runId: 'd-1',
      tool: 'dojo',
      references: ['123', 'DOJO-124'],
    });
    f.receive(finding('d-1', 'dojo', '123', 'FALSE POSITIVE'));
    f.receive({
      type: 'scanner_item',
      at: at(6),
      runId: 'd-1',
      tool: 'dojo',
      reference: 'DOJO-124',
      agentTool: 'Read',
    });
    f.row('Set 1').querySelector('.review-set-main').click();
    const view = f.pane();
    assert.equal(view.querySelector('#scanner-run-title').textContent, 'Set 1');
    assert.deepEqual(
      [...view.querySelectorAll('.scanner-card')].map(card => card.id),
      ['scanner-dojo-123', 'scanner-dojo-DOJO-124'],
    );
    assert.equal(
      view.querySelector('#scanner-counts').textContent,
      '1 / 2 · 1 active · 0 queued · 1 false positive · 0 true positive',
    );
    assert.equal(
      view.querySelector('#scanner-source').textContent,
      'DefectDojo · 2 findings entered · fixture-model. Nothing is posted to DefectDojo until you confirm each finding.',
    );
    const card = view.querySelector('#scanner-dojo-123');
    assert.equal(card.dataset.result, 'falsePositive');
    assert.equal(card.querySelector('.avit-disposition').textContent, 'FALSE POSITIVE');
    const actions = card.querySelector('.avit-actions').children;
    // The saved report is on the Findings page: the card offers View findings, and no reader or
    // download link.
    assert.deepEqual(
      actions.map(action => action.textContent),
      ['View findings →', 'Post to DefectDojo…'],
    );
    assert.equal(
      actions.some(action => action.localName === 'a'),
      false,
    );
    actions[0].click();
    assert.deepEqual(plain(f.shown), [{ reportId: 'rep-123', section: 'findings' }]);
    assert.equal(
      view.querySelector('#scanner-dojo-DOJO-124 .avit-detail').textContent,
      'Inspecting the repository (1 tool call)…',
    );
    // The view's header stops this set, as its row does.
    const stop = view.querySelector('.fp-run-stop');
    assert.equal(stop.getAttribute('aria-label'), 'Stop Set 1');
    stop.click();
    assert.deepEqual(f.sent, [{ action: 'scanner_batch_cancel', runId: 'd-1' }]);

    // The form shows; the detached view still applies the set's events.
    f.node('review-sets-new').click();
    f.receive(finding('d-1', 'dojo', 'DOJO-124', 'AMBIGUOUS'));
    const ambiguous = view.querySelector('#scanner-dojo-DOJO-124');
    assert.equal(ambiguous.dataset.result, 'ambiguous');
    assert.equal(ambiguous.querySelector('[data-post]'), null, 'only a verdict is posted');
    // The stored log keeps what a card uses, not the report's findings or links.
    const stored = JSON.parse(f.session.get(LOG('d-1')));
    assert.equal(stored[0].type, 'scanner_run_start');
    assert.deepEqual(stored.find(event => event.done).report, {
      id: 'rep-123',
      source: { semgrep: false },
    });
    assert.deepEqual(
      JSON.parse(f.session.get(INDEX_KEY)).map(entry => [entry.runId, entry.kind]),
      [['d-1', 'dojo']],
    );
  });

  it('Scenario: Given a running set, when a DefectDojo start is answered, then the new set is selected and announced and its form hears the reply; a refused SonarQube start answers its form only', () => {
    const f = page();
    twoRunning(f);
    // Focus is in the new-set form, where scanners.js's Start button is.
    const startButton = f.document.createElement('button');
    f.node('review-set-new').append(startButton);
    startButton.focus();
    f.receive({ type: 'scanner_run_update', run: scannerSummary('d-3', 3, 'dojo') });
    f.receive(scannerStart('d-3', 3, 'dojo', ['123', 'DOJO-124']));
    f.receive({ type: 'scanner_run_created', requestId: 'dojo-k1-1', runId: 'd-3', tool: 'dojo' });
    assert.deepEqual(plain(f.replies), [
      { requestId: 'dojo-k1-1', tool: 'dojo', runId: 'd-3', message: '' },
    ]);
    assert.equal(f.status(), 'Set 3 · DefectDojo started.');
    assert.equal(f.pane().querySelector('#scanner-run-title').textContent, 'Set 3');
    assert.equal(f.document.activeElement, f.row('Set 3').querySelector('.review-set-main'));
    assert.deepEqual(f.titles('review-sets-running'), ['Set 3', 'Set 2 · Payments', 'Set 1']);

    f.receive({
      type: 'scanner_batch_error',
      requestId: 'sonar-k2-1',
      tool: 'sonar',
      code: 'set_limit',
      message: '4 review sets are already running, the most this Workbench runs at once.',
    });
    assert.deepEqual(plain(f.replies.at(-1)), {
      requestId: 'sonar-k2-1',
      tool: 'sonar',
      runId: null,
      message: '4 review sets are already running, the most this Workbench runs at once.',
    });
    assert.deepEqual(f.titles('review-sets-running'), ['Set 3', 'Set 2 · Payments', 'Set 1']);
    assert.equal(f.node('fpreview-error').textContent, '', 'the ServiceNow form is not touched');

    // A set's own failure names its runId and goes to that set.
    f.receive({
      type: 'scanner_batch_error',
      at: at(8),
      runId: 'd-3',
      tool: 'dojo',
      code: 'search_failed',
      message: 'DefectDojo did not answer the search',
    });
    assert.equal(f.replies.length, 2);
    assert.match(
      f.pane().querySelector('#scanner-run-note').textContent,
      /DefectDojo did not answer the search/,
    );
    f.receive({
      type: 'scanner_run_update',
      run: scannerSummary('d-3', 3, 'dojo', {
        status: 'error',
        active: false,
        // The search failed, so the set never learnt its findings.
        total: null,
        error: { code: 'search_failed', message: 'DefectDojo did not answer the search' },
      }),
    });
    assert.deepEqual(f.toasts.at(-1), {
      message: 'Set 3 · DefectDojo failed: DefectDojo did not answer the search',
      error: true,
    });
    assert.equal(
      f.row('Set 3').querySelector('.review-set-counts').textContent,
      'Nothing reviewed',
    );
  });

  it('Scenario: Given a DefectDojo and a ServiceNow set running, when the DefectDojo set is stopped, then only it is cancelled, and once stopped it can be dismissed', () => {
    const f = page();
    f.receive({ type: 'avit_runs', runs: [summary('r-1', 1)], limits: { sets: 4, slots: 8 } });
    f.receive({
      type: 'scanner_runs',
      runs: [scannerSummary('d-2', 2, 'dojo')],
      limits: { sets: 4, slots: 8 },
    });
    f.receive(scannerStart('d-2', 2, 'dojo', ['123', 'DOJO-124']));
    f.receive(finding('d-2', 'dojo', '123', 'FALSE POSITIVE'));
    const stop = f.row('Set 2').querySelector('.review-set-actions').children[0];
    assert.equal(stop.getAttribute('aria-label'), 'Stop Set 2');
    stop.click();
    assert.deepEqual(f.sent, [{ action: 'scanner_batch_cancel', runId: 'd-2' }]);
    assert.equal(stop.getAttribute('aria-disabled'), 'true');
    assert.equal(stop.textContent, 'Stopping…');
    assert.equal(
      f.row('Set 1').querySelector('.review-set-actions').children[0].getAttribute('aria-disabled'),
      null,
    );

    // On Finding triage the news is the list's status line alone: a toast would be spoken twice.
    f.state.view = 'fpreview';
    const toasts = f.toasts.length;
    f.receive({ type: 'scanner_batch_cancel_ack', runId: 'd-2', accepted: true });
    assert.equal(
      f.status(),
      'Stopping Set 2 · DefectDojo. Findings already reviewed keep their reports in Findings.',
    );
    assert.equal(f.toasts.length, toasts);
    f.state.view = 'workbench';

    // The set's own view says so too.
    f.row('Set 2').querySelector('.review-set-main').click();
    const header = f.pane().querySelector('.fp-run-stop');
    assert.equal(header.getAttribute('aria-disabled'), 'true', 'already stopping');
    header.click();
    assert.equal(f.sent.length, 1, 'and pressing it again sends nothing');
    assert.match(f.pane().querySelector('#scanner-run-status').textContent, /^Stopping · /);

    f.receive({
      type: 'scanner_batch_complete',
      at: at(9),
      runId: 'd-2',
      tool: 'dojo',
      cancelled: true,
    });
    f.receive({
      type: 'scanner_run_update',
      run: scannerSummary('d-2', 2, 'dojo', {
        status: 'cancelled',
        active: false,
        done: 2,
        results: { falsePositive: 1, truePositive: 0, ambiguous: 0, error: 0, skipped: 1 },
      }),
    });
    assert.deepEqual(f.titles('review-sets-running'), ['Set 1']);
    assert.equal(
      f.toasts.at(-1).message,
      'Set 2 · DefectDojo stopped · 1 false positive · 0 true positive · 1 skipped',
    );
    const dismiss = f.row('Set 2').querySelector('.review-set-actions').children[1];
    assert.equal(dismiss.hidden, false);
    dismiss.click();
    assert.deepEqual(f.sent.at(-1), { action: 'scanner_run_dismiss', runId: 'd-2' });
    assert.equal(f.session.has(LOG('d-2')), false);
    assert.deepEqual(f.titles('review-sets-finished'), []);
  });

  it('Scenario: Given a reviewed finding in a DefectDojo set, when Post is pressed, then scanners.js gets the finding to confirm, and once posted the card shows what was done and offers Post no more, also after a reload', () => {
    const f = page();
    f.receive({
      type: 'scanner_runs',
      runs: [scannerSummary('d-1', 1, 'dojo')],
      limits: { sets: 4, slots: 8 },
    });
    f.receive(scannerStart('d-1', 1, 'dojo', ['123']));
    f.receive(
      finding('d-1', 'dojo', '123', 'TRUE POSITIVE', {
        unverified: true,
        report: { id: 'rep-123', sessionId: 's1', source: { semgrep: true } },
      }),
    );
    f.row('Set 1').querySelector('.review-set-main').click();
    f.pane().querySelector('#scanner-dojo-123 [data-post]').click();
    assert.equal(f.posts.length, 1);
    const [post] = f.posts;
    assert.deepEqual(
      [post.tool, post.reference, post.disposition, post.unverified, post.reportId, post.semgrep],
      ['dojo', '123', 'TRUE POSITIVE', true, 'rep-123', true],
    );
    post.posted(['Attached report', 'Note added', 7]);
    const card = f.pane().querySelector('#scanner-dojo-123');
    assert.equal(card.querySelector('[data-post]'), null);
    assert.deepEqual(
      card.querySelector('.avit-outcome').children.map(line => line.textContent),
      ['Attached report', 'Note added'],
    );

    const again = page({ session: f.session });
    const restored = again.pane().querySelector('#scanner-dojo-123');
    assert.equal(restored.querySelector('[data-post]'), null, 'a post is not offered twice');
    assert.deepEqual(
      restored.querySelector('.avit-outcome').children.map(line => line.textContent),
      ['Attached report', 'Note added'],
    );
    // The Workbench's log does not hold the post; this page's record of it stays.
    again.receive({
      type: 'scanner_runs',
      runs: [scannerSummary('d-1', 1, 'dojo', { status: 'complete', active: false, done: 1 })],
      limits: { sets: 4, slots: 8 },
    });
    again.receive({
      type: 'scanner_batch_replay',
      runId: 'd-1',
      active: false,
      events: [
        scannerStart('d-1', 1, 'dojo', ['123']),
        finding('d-1', 'dojo', '123', 'TRUE POSITIVE'),
        { type: 'scanner_batch_complete', at: at(7), runId: 'd-1', tool: 'dojo' },
      ],
    });
    assert.equal(again.pane().querySelector('#scanner-dojo-123 [data-post]'), null);

    const viewer = page({ review: false });
    viewer.receive({
      type: 'scanner_runs',
      runs: [scannerSummary('d-1', 1, 'dojo')],
      limits: { sets: 4, slots: 8 },
    });
    viewer.receive(scannerStart('d-1', 1, 'dojo', ['123']));
    viewer.receive(finding('d-1', 'dojo', '123', 'FALSE POSITIVE'));
    viewer.row('Set 1').querySelector('.review-set-main').click();
    assert.equal(viewer.pane().querySelector('[data-post]'), null);
    assert.equal(viewer.pane().querySelector('.fp-run-stop'), null);
  });

  it('Scenario: Given a finding posted from a set, when the Workbench’s record of the post arrives live, after a reconnect or in a replay, then every page shows it posted once and offers Post no more', () => {
    const limits = { sets: 4, slots: 8 };
    const listed = fields => ({
      type: 'scanner_runs',
      runs: [scannerSummary('d-1', 1, 'dojo', fields)],
      limits,
    });
    const recorded = (reference, lines, minute) => ({
      type: 'scanner_posted',
      at: at(minute),
      runId: 'd-1',
      tool: 'dojo',
      reference,
      lines,
    });
    const offered = (f, reference) =>
      f.pane().querySelector(`#scanner-dojo-${reference} [data-post]`) !== null;
    const outcome = (f, reference) =>
      f
        .pane()
        .querySelector(`#scanner-dojo-${reference} .avit-outcome`)
        .children.map(line => line.textContent);
    const storedPosts = f =>
      JSON.parse(f.session.get(LOG('d-1')))
        .filter(event => event.type === 'scanner_posted')
        .map(event => event.reference);
    const log = [
      scannerStart('d-1', 1, 'dojo', ['123', '124']),
      finding('d-1', 'dojo', '123', 'FALSE POSITIVE'),
      finding('d-1', 'dojo', '124', 'TRUE POSITIVE'),
    ];
    const f = page();
    f.receive(listed());
    for (const event of log) f.receive(event);
    f.row('Set 1').querySelector('.review-set-main').click();

    // This page's post names the set, so the Workbench records it in the set's log.
    f.pane().querySelector('#scanner-dojo-124 [data-post]').click();
    assert.equal(f.posts.at(-1).runId, 'd-1');
    f.posts.at(-1).posted(['Note added']);
    f.receive(recorded('124', ['Note added'], 8));
    assert.deepEqual(
      storedPosts(f),
      ['124'],
      'this page’s record and the Workbench’s are one post',
    );

    // Another page posted 123: its record arrives live.
    f.receive(recorded('123', ['Attached report', 'Closed as a false positive'], 9));
    assert.equal(offered(f, '123'), false);
    assert.deepEqual(outcome(f, '123'), ['Attached report', 'Closed as a false positive']);
    // The review's "Nothing was posted" gives way to the post, once, even when it arrives twice.
    const detail = reference =>
      f.pane().querySelector(`#scanner-dojo-${reference} .avit-detail`).textContent;
    assert.equal(detail('123'), 'Report saved to Findings. Posted to DefectDojo.');
    assert.equal(detail('124'), 'Report saved to Findings. Posted to DefectDojo.');
    f.receive({
      type: 'scanner_batch_replay',
      runId: 'd-1',
      active: false,
      events: [
        ...log,
        recorded('124', ['Note added'], 8),
        recorded('123', ['Attached report', 'Closed as a false positive'], 9),
      ],
    });
    assert.deepEqual(storedPosts(f), ['124', '123'], 'a replay brings each post once');
    assert.deepEqual([offered(f, '123'), offered(f, '124')], [false, false]);

    // A page that kept the finished set from before the post, and was away when it was made,
    // fetches the set's log once the Workbench's summary counts more posts than it shows.
    const away = page();
    away.receive(listed());
    for (const event of log) away.receive(event);
    away.receive({ type: 'scanner_batch_complete', at: at(7), runId: 'd-1', tool: 'dojo' });
    away.row('Set 1').querySelector('.review-set-main').click();
    assert.equal(offered(away, '123'), true);
    away.sent.length = 0;
    away.receive(listed({ status: 'complete', active: false, done: 2, posted: 1 }));
    assert.deepEqual(away.sent, [{ action: 'scanner_batch_attach', runId: 'd-1' }]);
    away.receive({
      type: 'scanner_batch_replay',
      runId: 'd-1',
      active: false,
      events: [
        ...log,
        { type: 'scanner_batch_complete', at: at(7), runId: 'd-1', tool: 'dojo' },
        recorded('123', ['Attached report', 'Closed as a false positive'], 9),
      ],
    });
    assert.equal(offered(away, '123'), false);
    assert.equal(offered(away, '124'), true);
    away.sent.length = 0;
    away.receive(listed({ status: 'complete', active: false, done: 2, posted: 1 }));
    assert.deepEqual(away.sent, [], 'a log that shows every post is not fetched again');

    // A set showing another set's result records a post of that result too: the post takes the place of the
    // review's "Nothing was posted", ahead of the set it was reviewed in.
    const mirror = page();
    mirror.receive(listed());
    mirror.receive(scannerStart('d-1', 1, 'dojo', ['125']));
    mirror.receive(
      finding('d-1', 'dojo', '125', 'FALSE POSITIVE', {
        detail: 'Report saved to Findings. Nothing was posted to DefectDojo. · reviewed in Set 2',
        sharedFrom: { runId: 'd-2', name: 'Set 2' },
      }),
    );
    mirror.row('Set 1').querySelector('.review-set-main').click();
    assert.equal(offered(mirror, '125'), true);
    mirror.receive(recorded('125', ['Closed as a false positive'], 9));
    assert.equal(offered(mirror, '125'), false);
    assert.equal(
      mirror.pane().querySelector('#scanner-dojo-125 .avit-detail').textContent,
      'Report saved to Findings. Posted to DefectDojo. · reviewed in Set 2',
    );

    // A page with no log of the set leaves the record to the log it fetches when it shows the set.
    const fresh = page();
    fresh.receive(listed({ status: 'complete', active: false, done: 2, posted: 1 }));
    fresh.receive(recorded('123', ['Attached report'], 9));
    assert.equal(fresh.session.has(LOG('d-1')), false);
    fresh.row('Set 1').querySelector('.review-set-main').click();
    assert.deepEqual(fresh.sent.at(-1), { action: 'scanner_batch_attach', runId: 'd-1' });
  });

  it('Scenario: Given stored DefectDojo and SonarQube sets, when the page loads and the restarted Workbench lists neither, then they come back from storage and the running one is marked interrupted', () => {
    const first = page();
    first.receive({
      type: 'scanner_runs',
      runs: [
        scannerSummary('d-1', 1, 'dojo'),
        scannerSummary('s-2', 2, 'sonar', { label: 'Mobile' }),
      ],
      limits: { sets: 4, slots: 8 },
    });
    first.receive(scannerStart('d-1', 1, 'dojo', ['123', 'DOJO-124']));
    first.receive(finding('d-1', 'dojo', '123', 'FALSE POSITIVE'));
    first.receive(scannerStart('s-2', 2, 'sonar', ['AYx1'], { label: 'Mobile' }));
    first.receive(finding('s-2', 'sonar', 'AYx1', 'TRUE POSITIVE'));
    first.receive({ type: 'scanner_batch_complete', at: at(7), runId: 's-2', tool: 'sonar' });
    assert.deepEqual(
      JSON.parse(first.session.get(INDEX_KEY)).map(entry => [entry.runId, entry.kind]),
      [
        ['s-2', 'sonar'],
        ['d-1', 'dojo'],
      ],
    );

    const f = page({ session: first.session });
    assert.deepEqual(f.titles('review-sets-running'), ['Set 1']);
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 2 · Mobile']);
    assert.equal(f.row('Set 2 · Mobile').querySelector('.review-set-monogram').textContent, 'SQ');
    assert.equal(
      f.row('Set 1').querySelector('.review-set-counts').textContent,
      '1 / 2 · 1 false positive · 0 true positive',
    );
    assert.equal(f.sent.length, 0, 'nothing is asked before the Workbench lists its sets');

    // The ServiceNow list does not speak for scanner sets.
    f.receive({ type: 'avit_runs', runs: [], limits: { sets: 4, slots: 8 } });
    assert.equal(f.row('Set 1').dataset.status, 'running');

    f.receive({ type: 'scanner_runs', runs: [], limits: { sets: 4, slots: 8 } });
    const interrupted = f.row('Set 1');
    assert.equal(interrupted.dataset.status, 'interrupted');
    assert.equal(f.status(), 'Set 1 · DefectDojo was interrupted when the Workbench restarted.');
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 2 · Mobile', 'Set 1'], 'newest first');
    interrupted.querySelector('.review-set-main').click();
    assert.match(
      f.pane().querySelector('#scanner-run-note').textContent,
      /Start the rest again in a new set\.$/,
    );
    assert.equal(
      f.row('Set 2 · Mobile').dataset.status,
      'complete',
      'a finished set stays as it was',
    );
  });
});

describe('Feature: report sets sit beside ServiceNow sets', () => {
  const REPORTS = [
    {
      id: 'imp-live',
      status: 'triaging',
      source: 'invicti',
      filename: 'shop-scan.pdf',
      title: '',
      counts: { total: 0, tp: 0, fp: 0, unverified: 0 },
      model: { provider: 'codex', model: 'fixture-model' },
      createdAt: Date.now() - 60_000,
      updatedAt: Date.now() - 30_000,
    },
    {
      id: 'imp-done',
      status: 'done',
      source: 'tickets',
      filename: 'contoso-tickets',
      title: 'Contoso tickets',
      counts: { total: 5, tp: 2, fp: 3, unverified: 0 },
      createdAt: Date.now() - 3_600_000,
      updatedAt: Date.now() - 3_000_000,
    },
    {
      id: 'imp-old',
      status: 'done',
      source: 'mobsf',
      filename: 'old.pdf',
      createdAt: Date.now() - 40 * 3_600_000,
      updatedAt: Date.now() - 39 * 3_600_000,
    },
  ];

  it('Scenario: Given imports on the Workbench, when Finding triage opens, then live and recent ones are rows and Open follows one in the scan report view', async () => {
    const f = page({ reports: REPORTS });
    f.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'fpreview' } }));
    await settle(3);
    assert.deepEqual(f.requests, [['GET', '/api/scan-import']]);
    assert.deepEqual(f.titles('review-sets-running'), ['shop-scan.pdf']);
    assert.deepEqual(f.titles('review-sets-finished'), ['Contoso tickets']);
    const live = f.row('shop-scan.pdf');
    assert.equal(live.dataset.kind, 'report');
    assert.equal(live.querySelector('.review-set-monogram').textContent, 'IN');
    assert.equal(live.querySelector('.operations-pill').textContent, 'Triaging');
    assert.equal(f.row('Contoso tickets').querySelector('.review-set-monogram').textContent, 'TK');
    assert.equal(
      f.row('Contoso tickets').querySelector('.review-set-counts').textContent,
      '5 findings · 2 TP · 3 FP · 0 unverified',
    );

    live.querySelector('.review-set-main').click();
    const card = f.pane();
    assert.equal(card.classList.contains('report-card'), true);
    const open = card.querySelector('[data-action="open"]');
    assert.equal(open.getAttribute('aria-label'), 'Open shop-scan.pdf in the scan report view');
    open.click();
    assert.deepEqual(f.views, ['scanimport']);
    assert.deepEqual(plain(f.follows), [{ id: 'imp-live' }]);

    // Stop asks the Workbench to cancel that import only.
    card.querySelector('[data-action="stop"]').click();
    await settle(3);
    assert.deepEqual(f.requests.at(-1), ['POST', '/api/scan-import/imp-live/cancel']);
  });

  it('Scenario: Given a finished report set, when it is dismissed, then it leaves the list and stays dismissed for this profile', async () => {
    const local = new Map();
    const f = page({ reports: REPORTS, local });
    f.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'fpreview' } }));
    await settle(3);
    f.row('Contoso tickets').querySelector('.review-set-actions').children[1].click();
    assert.deepEqual(JSON.parse(local.get(DISMISSED_KEY)), ['imp-done']);
    assert.equal(f.row('Contoso tickets'), undefined);
    const again = page({ reports: REPORTS, local });
    again.document.dispatchEvent(
      new DetailEvent('threatlint:view', { detail: { view: 'fpreview' } }),
    );
    await settle(3);
    assert.equal(again.row('Contoso tickets'), undefined);
  });

  it('Scenario: Given a live import, when its update says it finished, then the row moves and a toast names it', () => {
    const f = page();
    f.receive({
      type: 'scan_import_update',
      id: 'imp-1',
      status: 'parsing',
      detail: 'Parsing the report',
      scanImport: { id: 'imp-1', source: 'sonarqube', filename: 'sonar.json', createdAt: T0 },
    });
    assert.deepEqual(f.titles('review-sets-running'), ['sonar.json']);
    f.receive({
      type: 'scan_import_update',
      id: 'imp-1',
      status: 'error',
      detail: '',
      scanImport: { error: 'The report could not be read', updatedAt: Date.now() },
    });
    assert.deepEqual(f.titles('review-sets-finished'), ['sonar.json']);
    assert.deepEqual(f.toasts.at(-1), { message: 'sonar.json failed.', error: true });
    assert.equal(
      f.row('sonar.json').querySelector('.review-set-counts').textContent,
      'The report could not be read',
    );
  });
});

describe('Feature: an import that sends no updates here is read again', () => {
  it('Scenario: Given two live imports, when only one sends updates, then the list is read again until both have ended, and the end is announced once', async () => {
    let status = 'triaging';
    const job = (id, now) => ({ id, status: now, filename: `${id}.pdf`, createdAt: T0 });
    let fail = false;
    const f = page({
      reports: () => {
        if (fail) throw new Error('offline');
        return [job('here', 'triaging'), job('elsewhere', status)].map(item => ({
          ...item,
          updatedAt: Date.now(),
        }));
      },
    });
    /** The timer set last fires; answers how many times the list was read for it. */
    const wait = async () => {
      const [{ action }, before] = [f.timers.pop(), f.requests.length];
      assert.equal(f.timers.length, 0, 'one timer at a time');
      action();
      await settle(3);
      return f.requests.length - before;
    };
    const update = (id, now) => f.receive({ type: 'scan_import_update', id, status: now });
    f.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'fpreview' } }));
    await settle(3);
    update('here', 'triaging');
    assert.equal(await wait(), 1, 'one import had no update');
    fail = true;
    assert.equal(await wait(), 1);
    fail = false;
    for (const id of ['here', 'elsewhere']) update(id, 'triaging');
    assert.equal(await wait(), 0, 'both had an update');
    status = 'done';
    assert.equal(await wait(), 1);
    assert.deepEqual(f.titles('review-sets-running'), ['here.pdf']);
    assert.deepEqual(f.toasts, [{ message: 'elsewhere.pdf triaged.', error: false }]);
    update('elsewhere', 'done');
    assert.equal(f.toasts.length, 1);
    update('here', 'done');
    assert.equal(await wait(), 0);
    assert.equal(f.timers.length, 0, 'nothing is live any more');
  });
});

describe('Feature: the shell routes the runner messages of review sets', () => {
  it('Scenario: Given the booted shell, when the socket opens and set and import messages arrive, then it follows every set, lists them and relays import updates', async () => {
    const f = await bootShell({
      preferences: { provider: 'claude-code', models: {} },
      helpers: ['scanner-run.js'],
    });
    const relayed = f.events('threatlint:scan-import-update');
    const socket = f.sockets[0];
    socket.open();
    assert.deepEqual(socket.sent, [
      { action: 'avit_runs_attach' },
      { action: 'scanner_runs_attach' },
    ]);
    socket.receive({
      type: 'avit_runs',
      runs: [summary('r-1', 1), summary('r-2', 2, { status: 'complete', active: false })],
      limits: { sets: 4, slots: 8 },
    });
    assert.equal(f.node('fpreview-nav-count').textContent, '1');
    socket.receive({ type: 'avit_run_update', run: summary('r-3', 3) });
    assert.equal(f.node('fpreview-nav-count').textContent, '2');
    socket.receive({ type: 'avit_run_removed', runId: 'r-2' });
    assert.equal(f.node('review-sets-finished-group').hidden, true);
    const update = {
      type: 'scan_import_update',
      id: 'imp-1',
      status: 'queued',
      detail: '',
      scanImport: { id: 'imp-1', source: 'invicti', filename: 'shop-scan.pdf', createdAt: T0 },
    };
    socket.receive(update);
    assert.deepEqual(plain(relayed), [update]);
    assert.equal(f.node('fpreview-nav-count').textContent, '3');

    // DefectDojo and SonarQube sets reach the list too, and a refused start goes to its form
    // alone: no error toast, no pipeline state.
    const replies = f.events('threatlint:scanner-set-reply');
    socket.receive({
      type: 'scanner_runs',
      runs: [scannerSummary('d-4', 4, 'dojo')],
      limits: { sets: 4, slots: 8 },
    });
    assert.equal(f.node('fpreview-nav-count').textContent, '4');
    socket.receive({
      type: 'scanner_batch_error',
      requestId: 'dojo-k3-1',
      tool: 'dojo',
      code: 'set_limit',
      message: '4 review sets are already running, the most this Workbench runs at once.',
    });
    assert.deepEqual(
      plain(replies).map(reply => [reply.requestId, reply.runId]),
      [['dojo-k3-1', null]],
    );
    assert.equal(f.node('toast').classList.contains('error'), false);
    socket.receive({ type: 'scanner_run_removed', runId: 'd-4' });
    assert.equal(f.node('fpreview-nav-count').textContent, '3');

    // The Workbench's record of a post reaches the set's view.
    socket.receive(scannerStart('d-5', 5, 'dojo', ['123']));
    socket.receive(finding('d-5', 'dojo', '123', 'FALSE POSITIVE'));
    f.node('review-sets-running')
      .children.find(item => item.querySelector('.review-set-title').textContent === 'Set 5')
      .querySelector('.review-set-main')
      .click();
    const post = () => f.node('fpreview-results').querySelector('#scanner-dojo-123 [data-post]');
    assert.notEqual(post(), null);
    socket.receive({
      type: 'scanner_posted',
      at: at(9),
      runId: 'd-5',
      tool: 'dojo',
      reference: '123',
      lines: ['Note added'],
    });
    assert.equal(post(), null);
  });
});

const LIMITS = { sets: 4, slots: 8 };
const finished = (runId, seq, fields = {}) =>
  summary(runId, seq, { status: 'complete', active: false, done: 2, ...fields });
const complete = runId => ({ type: 'avit_batch_complete', at: at(9), runId });
const actions = (f, title) => f.row(title).querySelector('.review-set-actions').children;
const main = (f, title) => f.row(title).querySelector('.review-set-main');
/** Element identity, reported cheaply: a failed assert.equal on two elements prints the whole page. */
const same = (actual, expected, message = 'the same element') =>
  assert.ok(actual === expected, message);

describe('Feature: what happens elsewhere never brings back, strands or misnames a set', () => {
  it('Scenario: Given a finished set whose log is on its way, when it is dismissed first, then the late log does not bring it back, then or after a reload', () => {
    const f = page();
    f.receive({ type: 'avit_runs', runs: [finished('r-7', 7)], limits: LIMITS });
    main(f, 'Set 7').click();
    assert.deepEqual(f.sent, [{ action: 'avit_batch_attach', runId: 'r-7' }]);
    actions(f, 'Set 7')[1].click();
    assert.deepEqual(f.sent.at(-1), { action: 'avit_run_dismiss', runId: 'r-7' });
    // The Workbench answers the attach first, then removes the set.
    f.receive({
      type: 'avit_batch_replay',
      runId: 'r-7',
      active: false,
      events: [
        start('r-7', 7, ['AVIT0000001']),
        done('r-7', 'AVIT0000001', 'closed'),
        complete('r-7'),
      ],
    });
    f.receive({ type: 'avit_run_removed', runId: 'r-7' });
    assert.deepEqual(f.titles('review-sets-finished'), []);
    assert.equal(f.session.has(LOG('r-7')), false);
    assert.deepEqual(JSON.parse(f.session.get(INDEX_KEY)), []);
    const again = page({ session: f.session });
    again.receive({ type: 'avit_runs', runs: [], limits: LIMITS });
    assert.deepEqual(again.titles('review-sets-finished'), []);

    // A running set's log on connect still brings a set this page has not seen.
    f.receive({
      type: 'avit_batch_replay',
      runId: 'r-8',
      active: true,
      events: [start('r-8', 8, ['AVIT0000002'])],
    });
    assert.deepEqual(f.titles('review-sets-running'), ['Set 8']);
  });

  it('Scenario: Given a finished set whose log was asked for, when the connection drops before the answer, then the next list asks again instead of loading for good', () => {
    const f = page();
    f.receive({ type: 'avit_runs', runs: [finished('r-7', 7)], limits: LIMITS });
    main(f, 'Set 7').click();
    const attach = { action: 'avit_batch_attach', runId: 'r-7' };
    assert.deepEqual(f.sent, [attach]);
    // The socket closed after the attach was sent; the page reconnects and the lists come again.
    f.receive({ type: 'avit_runs', runs: [finished('r-7', 7)], limits: LIMITS });
    f.receive({ type: 'scanner_runs', runs: [], limits: LIMITS });
    assert.deepEqual(f.sent, [attach, attach]);
    f.receive({
      type: 'avit_batch_replay',
      runId: 'r-7',
      active: false,
      events: [
        start('r-7', 7, ['AVIT0000001']),
        done('r-7', 'AVIT0000001', 'closed'),
        complete('r-7'),
      ],
    });
    assert.equal(f.pane().querySelector('#avit-AVIT0000001').dataset.result, 'closed');
  });

  it('Scenario: Given the Workbench is not connected, when a set it may hold is dismissed or cleared, then the set stays and a toast says why; one only this session has goes', () => {
    const f = page();
    f.receive({ type: 'avit_runs', runs: [finished('r-7', 7)], limits: LIMITS });
    f.state.ws.readyState = 3;
    const dismiss = actions(f, 'Set 7')[1];
    dismiss.focus();
    dismiss.click();
    assert.deepEqual(f.sent, []);
    assert.deepEqual(f.toasts.at(-1), {
      message: 'The Workbench is not connected. Dismiss the set once it reconnects.',
      error: true,
    });
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 7']);
    same(f.document.activeElement, dismiss, 'focus stays where it was');
    f.node('review-sets-clear').click();
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 7']);
    assert.match(
      f.toasts.at(-1).message,
      /not connected\. Clear the finished sets once it reconnects/,
    );
    // Once connected, the dismiss reaches the Workbench, and the next list does not bring it back.
    f.state.ws.readyState = 1;
    dismiss.click();
    assert.deepEqual(f.sent, [{ action: 'avit_run_dismiss', runId: 'r-7' }]);
    f.receive({ type: 'avit_runs', runs: [], limits: LIMITS });
    assert.deepEqual(f.titles('review-sets-finished'), []);

    // Restored from this session before the Workbench lists its sets, a set may still be there.
    const first = page();
    first.receive({ type: 'avit_runs', runs: [summary('r-1', 1)], limits: LIMITS });
    first.receive(start('r-1', 1, ['AVIT0000001']));
    first.receive(done('r-1', 'AVIT0000001', 'closed'));
    first.receive(complete('r-1'));
    const g = page({ session: first.session, connected: false });
    actions(g, 'Set 1')[1].click();
    assert.deepEqual(g.titles('review-sets-finished'), ['Set 1']);
    assert.match(g.toasts.at(-1).message, /not connected/);
    // The Workbench lists none: this session's copy is all there is, and it goes without a word.
    g.receive({ type: 'avit_runs', runs: [], limits: LIMITS });
    actions(g, 'Set 1')[1].click();
    assert.deepEqual(g.titles('review-sets-finished'), []);
    assert.deepEqual(g.sent, []);
  });

  it('Scenario: Given sets this page showed running, when the same Workbench no longer lists one, then it ended while the page was away; when a restarted one lists none, the rest were interrupted', () => {
    const f = page();
    f.receive({
      type: 'avit_runs',
      runs: [summary('r-1', 1), summary('r-2', 2, { label: 'Payments' })],
      limits: LIMITS,
      instance: 'workbench-1',
    });
    f.receive(start('r-1', 1, ['AVIT0000001', 'AVIT0000002']));
    f.receive(start('r-2', 2, ['AVIT0000003'], { label: 'Payments' }));
    f.receive(done('r-1', 'AVIT0000001', 'closed'));
    // The page was away while Set 1 finished and another page cleared it.
    f.receive({
      type: 'avit_runs',
      runs: [summary('r-2', 2, { label: 'Payments' })],
      limits: LIMITS,
      instance: 'workbench-1',
    });
    const ended = f.row('Set 1');
    assert.equal(ended.dataset.status, 'ended');
    assert.equal(ended.querySelector('.operations-pill').textContent, 'Ended');
    assert.equal(ended.querySelector('.operations-pill').className, 'operations-pill is-stopped');
    assert.equal(
      f.status(),
      'Set 1 ended while this page was away, and the Workbench no longer has its outcome.',
    );
    main(f, 'Set 1').click();
    assert.equal(
      f.pane().querySelector('#fpreview-run-status').textContent,
      'Ended · outcome unavailable',
    );
    assert.match(f.pane().textContent, /no longer lists it.*Check ServiceNow for its results/);
    assert.doesNotMatch(f.pane().textContent, /restarted/);

    // After a reload, this session's copy still says so; a restarted Workbench interrupts the rest.
    const g = page({ session: f.session });
    assert.equal(g.row('Set 1').dataset.status, 'ended');
    g.receive({ type: 'avit_runs', runs: [], limits: LIMITS, instance: 'workbench-2' });
    assert.equal(g.row('Set 2 · Payments').dataset.status, 'interrupted');
    assert.equal(g.status(), 'Set 2 · Payments was interrupted when the Workbench restarted.');
  });

  it('Scenario: Given several sets this page showed running, when the restarted Workbench lists none, then one announcement names them all', () => {
    const first = page();
    twoRunning(first);
    const f = page({ session: first.session });
    f.receive({ type: 'avit_runs', runs: [], limits: LIMITS, instance: 'workbench-2' });
    assert.equal(
      f.status(),
      '2 sets were interrupted when the Workbench restarted: Set 2 · Payments, Set 1.',
    );
  });

  it('Scenario: Given the list of imports on its way, when a new import is announced live before it, then the list keeps that import', async () => {
    let answer;
    const f = page({ reports: () => new Promise(resolve => (answer = resolve)) });
    f.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'fpreview' } }));
    await settle(2);
    // Started in another tab, it finished before the list was answered without it.
    f.receive({
      type: 'scan_import_update',
      id: 'imp-new',
      status: 'done',
      detail: '',
      scanImport: {
        id: 'imp-new',
        source: 'sarif',
        filename: 'nightly.sarif',
        createdAt: Date.now(),
        updatedAt: Date.now(),
        counts: { total: 1, tp: 1, fp: 0, unverified: 0 },
      },
    });
    answer([]);
    await settle(3);
    assert.deepEqual(f.titles('review-sets-finished'), ['nightly.sarif']);
    // A later list without it drops it: the Workbench no longer has it.
    f.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'fpreview' } }));
    answer([]);
    await settle(3);
    assert.deepEqual(f.titles('review-sets-finished'), []);
  });
});

describe('Feature: keyboard and screen reader users keep their place', () => {
  it('Scenario: Given focus on a set’s Stop, when it is pressed and the set stops, then focus stays on Stopping… and then moves to the row’s Dismiss', () => {
    const f = page();
    twoRunning(f);
    const [stop, dismiss] = actions(f, 'Set 2 · Payments');
    stop.focus();
    stop.click();
    same(f.document.activeElement, stop);
    f.receive({
      type: 'avit_run_update',
      run: summary('r-2', 2, { label: 'Payments', status: 'cancelled', active: false }),
    });
    assert.equal(stop.hidden, true);
    same(f.document.activeElement, dismiss);

    // The selected set's header Stop hands focus to the set's heading once the set ends.
    main(f, 'Set 1').click();
    const header = f.pane().querySelector('.fp-run-stop');
    header.focus();
    f.receive(complete('r-1'));
    assert.equal(header.hidden, true);
    same(f.document.activeElement, f.pane().querySelector('#fpreview-run-title'));
  });

  it('Scenario: Given a set’s row, when its progress changes, then its name stays (title, kind, status) and the progress is its description', () => {
    const f = page();
    twoRunning(f);
    const button = main(f, 'Set 2 · Payments');
    const text = attribute =>
      button
        .getAttribute(attribute)
        .split(' ')
        .map(id => descendants(button, element => element.id === id)[0].textContent)
        .join(' ');
    assert.equal(text('aria-labelledby'), 'Set 2 · Payments ServiceNow Reviewing');
    assert.match(
      text('aria-describedby'),
      /^AVIT0000001, AVIT0000002 · started .* 0 \/ 2 · 0 closed/,
    );
    f.receive({
      type: 'avit_run_update',
      run: summary('r-2', 2, {
        label: 'Payments',
        done: 1,
        results: { closed: 1, noted: 0, blocked: 0, error: 0, skipped: 0 },
      }),
    });
    assert.equal(text('aria-labelledby'), 'Set 2 · Payments ServiceNow Reviewing');
    assert.match(text('aria-describedby'), / 1 \/ 2 · 1 closed/);
    // Each row's ids are its own.
    assert.notEqual(
      main(f, 'Set 1').getAttribute('aria-labelledby'),
      button.getAttribute('aria-labelledby'),
    );
    assert.match(
      publicSource('styles.css'),
      /\.review-set-row \.operations-pill,\s*\.review-set-report \.operations-pill \{\s*text-transform: uppercase;/,
    );
  });

  it('Scenario: Given a triaging report set’s card, when progress ticks, it is stopped and then ends, then the card stays and focus moves only when its button goes', async () => {
    const f = page({
      reports: [
        {
          id: 'imp-live',
          status: 'triaging',
          source: 'invicti',
          filename: 'shop-scan.pdf',
          detail: 'Reading source (Read)',
          createdAt: Date.now() - 60_000,
          updatedAt: Date.now() - 30_000,
        },
      ],
      answers: { '/api/scan-import/imp-live/cancel': { accepted: true } },
    });
    f.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'fpreview' } }));
    await settle(3);
    main(f, 'shop-scan.pdf').click();
    const card = f.pane();
    const stop = card.querySelector('[data-action="stop"]');
    stop.focus();
    for (const detail of ['Reading source (Grep)', 'Reading source (Glob)'])
      f.receive({ type: 'scan_import_update', id: 'imp-live', status: 'triaging', detail });
    same(f.pane(), card, 'the card is updated in place');
    assert.equal(
      card.querySelector('.review-set-report-detail').textContent,
      'Reading source (Glob)',
    );
    same(card.querySelector('[data-action="stop"]'), stop);
    same(f.document.activeElement, stop);

    stop.click();
    same(card.querySelector('[data-action="stop"]'), stop);
    assert.equal(stop.getAttribute('aria-disabled'), 'true');
    assert.equal(stop.textContent, 'Stopping…');
    same(f.document.activeElement, stop);
    await settle(3);
    f.receive({ type: 'scan_import_update', id: 'imp-live', status: 'cancelled', detail: '' });
    same(f.pane(), card);
    assert.equal(card.querySelector('[data-action="stop"]'), null);
    same(f.document.activeElement, card.querySelector('[data-action="dismiss"]'));
    assert.equal(card.querySelector('.operations-pill').textContent, 'Stopped');
  });

  it('Scenario: Given focus on a row, when another page dismisses its set, then focus moves to the nearest row; when the selected set goes, it is announced and focus in the pane moves to New review set', () => {
    const f = page();
    f.receive({
      type: 'avit_runs',
      runs: [finished('r-1', 1), finished('r-2', 2), finished('r-3', 3)],
      limits: LIMITS,
    });
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 3', 'Set 2', 'Set 1']);
    const next = main(f, 'Set 1');
    main(f, 'Set 2').focus();
    f.receive({ type: 'avit_run_removed', runId: 'r-2' });
    same(f.document.activeElement, next);

    main(f, 'Set 3').click();
    f.pane().querySelector('h2').focus();
    f.receive({ type: 'avit_run_removed', runId: 'r-3' });
    assert.equal(f.node('review-set-new').hidden, false);
    assert.equal(f.status(), 'Set 3 was removed from Review sets.');
    same(f.document.activeElement, f.node('review-sets-new'));

    // This page's own Dismiss of the selected set is not announced as a removal.
    main(f, 'Set 1').click();
    actions(f, 'Set 1')[1].click();
    assert.equal(f.status(), 'Set 3 was removed from Review sets.');
  });

  it('Scenario: Given the one-column layout, when a row is selected, then the pane below the list is scrolled into view', () => {
    const f = page({ stacked: true });
    twoRunning(f);
    main(f, 'Set 1').click();
    assert.equal(f.node('triage-pane').scrolled, true);
    const wide = page({ stacked: false });
    twoRunning(wide);
    main(wide, 'Set 1').click();
    assert.equal(wide.node('triage-pane').scrolled, undefined);
  });

  it('Scenario: Given finished sets, when Clear finished is pressed, then it asks first and clears nothing on No; on Yes it clears them and says how many', () => {
    const asked = [];
    let answer = false;
    const f = page({ confirm: message => (asked.push(message), answer) });
    f.receive({
      type: 'avit_runs',
      runs: [finished('r-1', 1), finished('r-2', 2)],
      limits: LIMITS,
    });
    f.node('review-sets-clear').click();
    assert.equal(asked.length, 1);
    assert.match(asked[0], /^Clear 2 finished review sets\? .*every page.*cannot be undone\.$/);
    assert.deepEqual(f.sent, []);
    assert.deepEqual(f.titles('review-sets-finished'), ['Set 2', 'Set 1']);
    answer = true;
    f.node('review-sets-clear').click();
    assert.deepEqual(f.sent, [
      { action: 'avit_run_dismiss', runId: 'r-1' },
      { action: 'avit_run_dismiss', runId: 'r-2' },
    ]);
    assert.equal(f.status(), '2 finished review sets cleared.');
    same(f.document.activeElement, f.node('review-sets-new'));
  });
});

describe('Feature: every report set has a name of its own, in the words other sets use', () => {
  it('Scenario: Given the same report uploaded more than once, when they are listed, then their names say when each started, and a finished one is Complete', async () => {
    const minute = 60_000;
    const base = Math.floor(Date.now() / minute) * minute - 30 * minute;
    const job = (id, status, createdAt) => ({
      id,
      status,
      source: 'invicti',
      filename: 'shop-scan.pdf',
      counts: { total: 1, tp: 1, fp: 0, unverified: 0 },
      createdAt,
      updatedAt: createdAt + 1000,
    });
    const f = page({
      reports: [
        job('imp-1', 'done', base),
        job('imp-2', 'triaging', base + 10 * minute),
        job('imp-3', 'done', base + 10 * minute + 1000),
      ],
    });
    f.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'fpreview' } }));
    await settle(3);
    const clock = value =>
      new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const later = `shop-scan.pdf, started ${clock(base + 10 * minute)}`;
    assert.deepEqual(f.titles('review-sets-running'), [`${later} (1)`]);
    assert.deepEqual(f.titles('review-sets-finished'), [
      `${later} (2)`,
      `shop-scan.pdf, started ${clock(base)}`,
    ]);
    assert.equal(actions(f, `${later} (1)`)[0].getAttribute('aria-label'), `Stop ${later} (1)`);
    assert.equal(f.row(`${later} (2)`).querySelector('.operations-pill').textContent, 'Complete');
    f.receive({ type: 'scan_import_update', id: 'imp-2', status: 'done', detail: '' });
    assert.deepEqual(f.toasts.at(-1), { message: `${later} (1) triaged.`, error: false });
  });

  it('Scenario: Given a DefectDojo set, when its findings move on, then each card and the header use the words a ServiceNow set uses', () => {
    const f = page();
    f.receive({
      type: 'scanner_runs',
      runs: [scannerSummary('d-1', 1, 'dojo'), scannerSummary('d-2', 2, 'dojo')],
      limits: LIMITS,
    });
    f.receive(scannerStart('d-1', 1, 'dojo', ['123', 'DOJO-124']));
    main(f, 'Set 1').click();
    f.receive({
      type: 'scanner_item',
      at: at(5),
      runId: 'd-1',
      tool: 'dojo',
      reference: '123',
      stage: 'triage',
    });
    const stage = reference =>
      f.pane().querySelector(`#scanner-dojo-${reference} .avit-stage`).textContent;
    assert.equal(stage('123'), 'Reviewing');
    // The counts line is a live region: a tool call that changes no count leaves its nodes alone.
    const counts = f.pane().querySelector('#scanner-counts');
    const strong = counts.firstChild;
    f.receive({
      type: 'scanner_item',
      at: at(5),
      runId: 'd-1',
      tool: 'dojo',
      reference: '123',
      agentTool: 'Read',
    });
    same(counts.firstChild, strong, 'the counts are left alone');
    f.receive(finding('d-1', 'dojo', '123', 'FALSE POSITIVE'));
    assert.equal(stage('123'), 'Report saved');
    assert.ok(counts.firstChild !== strong, 'a changed count is redrawn');
    f.receive({
      type: 'scanner_batch_error',
      at: at(9),
      runId: 'd-1',
      tool: 'dojo',
      message: 'DefectDojo refused',
    });
    assert.equal(f.pane().querySelector('#scanner-run-status').textContent, 'Failed');

    // A set that fails before any finding gets under way did not start.
    f.receive(scannerStart('d-2', 2, 'dojo', ['125']));
    f.receive({
      type: 'scanner_batch_error',
      at: at(9),
      runId: 'd-2',
      tool: 'dojo',
      message: 'No token',
    });
    main(f, 'Set 2').click();
    assert.equal(f.pane().querySelector('#scanner-run-status').textContent, 'Did not start');
  });

  it('Scenario: Given the styles, then finished cards wrap their actions and the list’s group titles meet AA contrast', () => {
    const css = publicSource('styles.css');
    assert.match(css, /\.avit-card \.avit-actions \{[^}]*flex-wrap: wrap;/);
    assert.match(css, /\.review-sets-group-title \{[^}]*color: var\(--muted\);/);
    assert.match(css, /button:disabled,\s*button\[aria-disabled="true"\] \{/);
  });
});
