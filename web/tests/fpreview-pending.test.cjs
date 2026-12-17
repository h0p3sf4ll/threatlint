'use strict';

/**
 * Feature tests for the finding-triage panel of kept reviews, "ServiceNow updates to retry"
 * (web/public/fpreview-pending.js), how the run view takes a retry's steps
 * (web/public/fpreview-run.js), and how the Workbench shell (web/public/app.js) asks for,
 * retries, discards and reports kept reviews over its socket.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { integer } = require('../public/platform-controls.js');
const {
  DetailEvent,
  createDocument,
  createStorage,
  loadWithKernel,
  publicSource,
} = require('./helpers/dom.cjs');
const { snapshot } = require('./helpers/dom-snapshot.cjs');
const { AVIT_INSTANCE, rowsFor } = require('./helpers/hostile-urls.cjs');
const { bootShell } = require('./helpers/shell-fixture.cjs');
const { KEPT_NOTE } = require('../lib/avit-review.cjs');

const INSTANCE = 'https://acme.service-now.com';
const TEMPLATE =
  `${INSTANCE}/nav_to.do?uri=sn_vul_app_vulnerable_item.do` +
  '%3Fsysparm_query%3Dnumber%3DAVIT0000001';
const HOSTILE = '<img src=x onerror=alert(1)>';
const KEPT = {
  id: '0f8fad5b-d9cb-469f-a165-70867728950e',
  avit: 'AVIT0000001',
  disposition: 'FALSE POSITIVE',
  url: '',
  createdAt: '2026-12-01T10:30:00.000Z',
  updatedAt: '2026-12-02T10:30:00.000Z',
  expiresAt: '2026-12-15T10:30:00.000Z',
  attempts: 2,
  lastError: `ServiceNow request timed out ${HOSTILE}`,
  fixPrNotOpened: false,
  instance: INSTANCE,
  outcomeUnknown: false,
};
const OTHER = {
  ...KEPT,
  id: '7c9e6679-7425-40de-944b-e07fc1f90ae7',
  avit: 'AVIT0000002',
  disposition: 'TRUE POSITIVE',
  attempts: 1,
  lastError: '',
  fixPrNotOpened: true,
};

function globals(document, window, storage) {
  return {
    document,
    window,
    URL,
    Event,
    CustomEvent: DetailEvent,
    sessionStorage: storage,
    localStorage: storage,
    setTimeout: action => {
      action();
      return 1;
    },
    clearTimeout() {},
    location: { hash: '' },
    console,
  };
}

/**
 * The panel and the run view in one fake page, as index.html loads them. fallback is the page's
 * button that takes focus when the last kept review leaves the panel; elsewhere is another
 * control of the page.
 */
function panel({ instance = INSTANCE, answer = true } = {}) {
  const document = createDocument({ autoCreate: true });
  const root = document.createElement('section');
  const results = document.createElement('main');
  const fallback = document.createElement('button');
  const elsewhere = document.createElement('input');
  const storage = createStorage();
  const window = new EventTarget();
  window.ThreatlintProfile = { sessionStorage: storage };
  const questions = [];
  window.confirm = question => {
    questions.push(question);
    return answer;
  };
  const context = loadWithKernel('fpreview-run.js', globals(document, window, storage));
  loadWithKernel('fpreview-pending.js', context);
  const calls = { retry: [], discard: [] };
  // What each retry said about confirmation, as plain values (the panel runs in another realm).
  const confirmedRetries = [];
  const page = { canAct: true, sent: true };
  const view = window.ThreatlintFpPending.create(root, {
    retry: (item, options) => {
      calls.retry.push(item.id);
      confirmedRetries.push(options?.confirmed);
      return page.sent;
    },
    discard: item => {
      calls.discard.push(item.id);
      return true;
    },
    canAct: () => page.canAct,
    getServiceNowInstance: () => instance,
    focusFallback: () => fallback.focus(),
  });
  const run = window.ThreatlintFpRun.create(results, { getServiceNowInstance: () => instance });
  const items = () => root.querySelectorAll('.fp-pending-item');
  const buttons = node => node.querySelectorAll('button');
  const control = (node, action) => buttons(node).find(b => b.dataset.action === action);
  const status = () => root.querySelector('.fp-pending-status');
  return {
    ...{ document, root, results, view, run, calls, page, questions, items, control, status },
    ...{ storage, fallback, elsewhere, confirmedRetries },
  };
}

describe('Feature: the kept reviews panel lists what the Workbench keeps', () => {
  it(
    'Scenario: Given index.html, when read, then the panel ships hidden above the review sets ' +
      'and the triage pane, and its script loads deferred after the run view',
    () => {
      const html = publicSource('index.html');
      assert.match(
        html,
        /<section id="fpreview-pending" class="fp-pending" hidden><\/section>\s*<div class="triage-workspace">/,
      );
      const scripts = [...html.matchAll(/<script src="\/([^"]+)" defer>/g)].map(match => match[1]);
      assert.equal(scripts.indexOf('fpreview-pending.js'), scripts.indexOf('fpreview-run.js') + 1);
      assert.ok(scripts.indexOf('fpreview-pending.js') < scripts.indexOf('app.js'));
    },
  );

  it('Scenario: Given no kept reviews, when rendered, then the panel stays hidden', () => {
    const f = panel();
    assert.equal(f.root.hidden, true);
    f.view.render([], null);
    assert.equal(f.root.hidden, true);
    assert.equal(f.items().length, 0);
    assert.equal(f.status().textContent, '');
  });

  it(
    'Scenario: Given two kept reviews, when rendered, then each shows its AVIT, disposition, ' +
      'when it was kept, its attempts, when it is deleted and its last error, as text',
    () => {
      const f = panel();
      f.view.render([KEPT, OTHER], null);
      assert.equal(f.root.hidden, false);
      assert.equal(f.root.querySelector('h2').textContent, 'ServiceNow updates to retry');
      assert.match(
        f.root.querySelector('.fp-pending-note').textContent,
        /did not complete their update.*without a new review.*deleted 14 days after/,
      );
      assert.equal(f.root.getAttribute('aria-labelledby'), 'fpreview-pending-title');
      assert.equal(f.status().getAttribute('aria-live'), 'polite');
      assert.equal(f.root.querySelector('.fp-pending-count').textContent, '2 kept reviews');
      const [first, second] = f.items();
      assert.equal(first.dataset.id, KEPT.id);
      const link = first.querySelector('.avit-id');
      assert.equal(link.tagName, 'A');
      assert.equal(link.getAttribute('href'), TEMPLATE);
      assert.equal(link.rel, 'noopener noreferrer');
      assert.equal(link.target, '_blank');
      const badge = first.querySelector('.disposition-badge');
      assert.equal(badge.textContent, 'FALSE POSITIVE');
      assert.ok(badge.classList.contains('avit-disposition'));
      const kept = new Date(KEPT.createdAt).toLocaleString([], {
        dateStyle: 'medium',
        timeStyle: 'short',
      });
      const deleted = new Date(KEPT.expiresAt).toLocaleString([], { dateStyle: 'medium' });
      assert.equal(
        first.querySelector('.fp-pending-meta').textContent,
        `Kept for acme.service-now.com on ${kept} · 2 attempts · deleted after ${deleted}`,
      );
      assert.equal(first.querySelector('.fp-pending-instance'), null);
      assert.deepEqual(
        first.querySelectorAll('time').map(node => node.dateTime),
        [KEPT.createdAt, KEPT.expiresAt],
      );
      assert.equal(
        first.querySelector('.fp-pending-error').textContent,
        `Last error: ${KEPT.lastError}`,
      );
      assert.equal(first.querySelector('.fp-pending-fixpr'), null);
      assert.match(second.querySelector('.fp-pending-meta').textContent, / · 1 attempt · /);
      assert.equal(second.querySelector('.fp-pending-error'), null);
      assert.match(
        second.querySelector('.fp-pending-fixpr').textContent,
        /does not open it.*Review the AVIT again/,
      );
      assert.deepEqual(
        f.control(first, 'retry').getAttribute('aria-label'),
        'Retry update for AVIT0000001',
      );
      assert.equal(f.control(first, 'retry').textContent, 'Retry update');
      assert.equal(f.control(first, 'discard').textContent, 'Discard');
      assert.equal(f.control(first, 'retry').type, 'button');
      assert.equal(f.control(first, 'retry').disabled, false);
    },
  );

  it(
    'Scenario: Given every row of the hostile-URL table as a kept record URL with the instance ' +
      'set, when rendered, then the AVIT links exactly where a run card would, and is plain ' +
      'text where that check refuses',
    () => {
      for (const row of rowsFor('avit')) {
        const f = panel({ instance: AVIT_INSTANCE });
        f.view.render([{ ...KEPT, instance: AVIT_INSTANCE, url: row.value }], null);
        const id = f.items()[0].querySelector('.avit-id');
        assert.equal(id.textContent, 'AVIT0000001', row.name);
        if (row.avit) {
          assert.equal(id.tagName, 'A', row.name);
          assert.equal(id.getAttribute('href'), row.avit, row.name);
          assert.equal(id.rel, 'noopener noreferrer', row.name);
        } else if (!row.value) {
          // No record URL: the instance gives the link, as it gives a run card.
          assert.equal(id.getAttribute('href'), TEMPLATE, row.name);
        } else {
          assert.equal(id.tagName, 'SPAN', row.name);
          assert.equal(f.items()[0].querySelectorAll('a').length, 0, row.name);
        }
      }
      const f = panel({ instance: '' });
      f.view.render([{ ...KEPT, instance: undefined }], null);
      assert.equal(f.items()[0].querySelector('.avit-id').tagName, 'SPAN');
    },
  );

  it(
    'Scenario: Given a kept review, when rendered, then it says which ServiceNow it was kept ' +
      'for and links there; given ServiceNow is now set to another instance, then it says so ' +
      'and Retry update stays enabled, since the Workbench answers that retry',
    () => {
      const moved = panel({ instance: 'https://other.service-now.com/' });
      moved.view.render([KEPT], null);
      const [item] = moved.items();
      assert.match(
        item.querySelector('.fp-pending-meta').textContent,
        /^Kept for acme\.service-now\.com on /,
      );
      assert.equal(item.querySelector('.avit-id').getAttribute('href'), TEMPLATE);
      const note = item.querySelector('.fp-pending-instance');
      assert.equal(
        note.textContent,
        'ServiceNow is now set to other.service-now.com. Set it back to acme.service-now.com to ' +
          'retry this update, or discard it.',
      );
      assert.ok(note.classList.contains('fp-status-warn'));
      assert.equal(moved.control(item, 'retry').disabled, false);
      // The same instance, written with a trailing slash, is no change.
      const same = panel({ instance: `${INSTANCE}/` });
      same.view.render([KEPT], null);
      assert.equal(same.items()[0].querySelector('.fp-pending-instance'), null);
      // No instance set: the record still links to the instance the review was kept for.
      const unset = panel({ instance: '' });
      unset.view.render([KEPT], null);
      assert.equal(unset.items()[0].querySelector('.fp-pending-instance'), null);
      assert.equal(unset.items()[0].querySelector('.avit-id').getAttribute('href'), TEMPLATE);
      // An entry without a usable https instance says only when it was kept.
      for (const value of [undefined, 'http://acme.service-now.com', 'not a url', HOSTILE]) {
        const f = panel({ instance: 'https://other.service-now.com' });
        f.view.render([{ ...KEPT, instance: value }], null);
        assert.doesNotMatch(f.items()[0].querySelector('.fp-pending-meta').textContent, /for/);
        assert.equal(f.items()[0].querySelector('.fp-pending-instance'), null, String(value));
      }
    },
  );

  it('Scenario: Given malformed entries, when rendered, then only usable ones are listed', () => {
    const f = panel();
    f.view.render([null, { avit: 'AVIT1' }, { id: 7, avit: 'AVIT2' }, KEPT], null);
    assert.equal(f.items().length, 1);
    f.view.render('not a list', null);
    assert.equal(f.root.hidden, true);
  });
});

describe('Feature: Retry update and Discard act only when the page may', () => {
  it(
    'Scenario: Given the page cannot act, when rendered, then both buttons are disabled and ' +
      'the status says when they are available; given it can again, then they are enabled',
    () => {
      const f = panel();
      f.page.canAct = false;
      f.view.render([KEPT, OTHER], null);
      for (const node of f.items()) {
        assert.equal(f.control(node, 'retry').disabled, true);
        assert.equal(f.control(node, 'discard').disabled, true);
      }
      assert.match(f.status().textContent, /available when the Workbench is connected/);
      f.page.canAct = true;
      f.view.refresh();
      assert.equal(f.control(f.items()[0], 'retry').disabled, false);
      assert.equal(f.status().textContent, '');
    },
  );

  it(
    'Scenario: Given a kept review, when Retry update is pressed, then the retry is asked for ' +
      'once, every button is disabled and the item says Updating ServiceNow… until it ends',
    () => {
      const f = panel();
      f.view.render([KEPT, OTHER], null);
      f.control(f.items()[0], 'retry').focus();
      f.control(f.items()[0], 'retry').click();
      assert.deepEqual(f.calls.retry, [KEPT.id]);
      assert.equal(f.view.retrying, KEPT.id);
      assert.equal(f.view.started, KEPT.id);
      const [first, second] = f.items();
      assert.match(first.querySelector('.fp-pending-progress').textContent, /Updating ServiceNow…/);
      assert.equal(first.getAttribute('aria-busy'), 'true');
      assert.equal(second.querySelector('.fp-pending-progress'), null);
      for (const node of f.items())
        for (const control of node.querySelectorAll('button')) assert.equal(control.disabled, true);
      assert.equal(f.status().textContent, 'Updating ServiceNow for AVIT0000001…');
      // The disabled button cannot keep focus: the heading takes it, not the top of the page.
      assert.equal(f.document.activeElement, f.root.querySelector('h2'));
      f.control(f.items()[1], 'retry').click();
      assert.deepEqual(f.calls.retry, [KEPT.id], 'a second retry is not asked for');
      f.view.step({ type: 'avit_item', writebackRetry: KEPT.id, stage: 'resolving', detail: 'X' });
      assert.equal(f.items()[0].querySelector('.fp-pending-step').textContent, 'X');
      f.view.step({ type: 'avit_item', writebackRetry: OTHER.id, stage: 'resolving', detail: 'Y' });
      assert.equal(f.items()[0].querySelector('.fp-pending-step').textContent, 'X');
      f.view.setRetrying(null);
      assert.equal(f.view.retrying, null);
      assert.equal(f.items()[0].querySelector('.fp-pending-progress'), null);
      assert.equal(f.control(f.items()[0], 'retry').disabled, false);
    },
  );

  it('Scenario: Given the page could not send the retry, then nothing is marked in progress', () => {
    const f = panel();
    f.page.sent = false;
    f.view.render([KEPT], null);
    f.control(f.items()[0], 'retry').click();
    assert.deepEqual(f.calls.retry, [KEPT.id]);
    assert.equal(f.view.retrying, null);
    assert.equal(f.control(f.items()[0], 'retry').disabled, false);
  });

  it(
    'Scenario: Given the Workbench reports another retry in progress, when rendered, then ' +
      'that item is updating and no button acts',
    () => {
      const f = panel();
      f.view.render([KEPT, OTHER], OTHER.id);
      assert.equal(f.view.retrying, OTHER.id);
      assert.equal(f.view.started, null);
      assert.ok(f.items()[1].querySelector('.fp-pending-progress'));
      f.control(f.items()[0], 'retry').click();
      f.control(f.items()[0], 'discard').click();
      assert.deepEqual(f.calls, { retry: [], discard: [] });
      f.view.render([KEPT], null);
      assert.equal(f.control(f.items()[0], 'retry').disabled, false);
    },
  );

  it(
    'Scenario: Given a kept review, when Discard is pressed, then the page asks first, naming ' +
      'the AVIT and that the review cannot be recovered, and discards only when confirmed',
    () => {
      const refused = panel({ answer: false });
      refused.view.render([KEPT], null);
      refused.control(refused.items()[0], 'discard').click();
      assert.equal(refused.questions.length, 1);
      assert.match(refused.questions[0], /AVIT0000001/);
      assert.match(refused.questions[0], /cannot be recovered/);
      assert.deepEqual(refused.calls.discard, []);
      const confirmed = panel();
      confirmed.view.render([KEPT], null);
      confirmed.control(confirmed.items()[0], 'discard').click();
      assert.deepEqual(confirmed.calls.discard, [KEPT.id]);
      assert.equal(confirmed.view.avitOf(KEPT.id), 'AVIT0000001');
    },
  );

  it(
    'Scenario: Given a kept review whose last attempt may have been applied in part, when ' +
      'Retry update is pressed, then the page asks first and retries only when confirmed; a ' +
      'review without that doubt is retried without asking',
    () => {
      const doubtful = { ...KEPT, outcomeUnknown: true };
      const question =
        'ServiceNow may already have applied part of this update to AVIT0000001. Check the AVIT ' +
        'first: retrying can add a second work note or closure. Retry anyway?';
      const refused = panel({ answer: false });
      refused.view.render([doubtful], null);
      refused.control(refused.items()[0], 'retry').click();
      assert.deepEqual(refused.questions, [question]);
      assert.deepEqual(refused.calls.retry, []);
      assert.equal(refused.view.retrying, null);
      assert.equal(refused.control(refused.items()[0], 'retry').disabled, false);
      const confirmed = panel();
      confirmed.view.render([doubtful], null);
      confirmed.control(confirmed.items()[0], 'retry').click();
      assert.deepEqual(confirmed.questions, [question]);
      assert.deepEqual(confirmed.calls.retry, [KEPT.id]);
      // The Workbench refuses an unconfirmed retry of such a review, so the page says it was confirmed.
      assert.deepEqual(confirmed.confirmedRetries, [true]);
      assert.equal(confirmed.view.started, KEPT.id);
      const plain = panel({ answer: false });
      plain.view.render([KEPT, { ...OTHER, outcomeUnknown: 'yes' }], null);
      plain.control(plain.items()[0], 'retry').click();
      assert.deepEqual(plain.questions, []);
      assert.deepEqual(plain.calls.retry, [KEPT.id]);
      assert.deepEqual(plain.confirmedRetries, [false]);
    },
  );

  it(
    'Scenario: Given a kept review whose update is already on the AVIT but that could not be ' +
      'removed, when it is shown, then it says to discard it and offers only Discard',
    () => {
      const f = panel();
      f.view.render(
        [
          { ...KEPT, alreadyUpdated: true },
          { ...OTHER, alreadyUpdated: 'yes' },
        ],
        null,
      );
      const [updated, other] = f.items();
      assert.equal(f.control(updated, 'retry'), undefined);
      assert.equal(f.control(updated, 'discard').disabled, false);
      assert.equal(
        updated.querySelector('.fp-pending-updated').textContent,
        "ServiceNow already has this review's update for AVIT0000001. Discard it: a retry would add the work note or closure again.",
      );
      // Only true counts: any other value keeps the usual actions.
      assert.ok(f.control(other, 'retry'));
      assert.equal(other.querySelector('.fp-pending-updated'), null);
      // Never retried, so no note asks to set the instance back to retry it.
      const moved = panel({ instance: 'https://other.service-now.com' });
      moved.view.render([{ ...KEPT, alreadyUpdated: true }, OTHER], null);
      assert.equal(moved.items()[0].querySelector('.fp-pending-instance'), null);
      assert.ok(moved.items()[1].querySelector('.fp-pending-instance'));
    },
  );

  it(
    'Scenario: Given the Workbench announces a retry another page started, when its steps ' +
      'arrive and it ends, then that item updates with its latest step, no button acts, and ' +
      'its end is not this page’s to report',
    () => {
      const f = panel();
      f.view.render([KEPT, OTHER], null);
      f.view.begin(OTHER.id);
      assert.equal(f.view.retrying, OTHER.id);
      assert.equal(f.view.started, null);
      const second = () => f.items()[1];
      assert.ok(second().querySelector('.fp-pending-progress'));
      assert.equal(second().getAttribute('aria-busy'), 'true');
      for (const node of f.items())
        for (const control of node.querySelectorAll('button')) assert.equal(control.disabled, true);
      assert.equal(f.status().textContent, 'Updating ServiceNow for AVIT0000002…');
      f.view.step({ type: 'avit_item', writebackRetry: OTHER.id, stage: 'resolving', detail: 'Z' });
      assert.equal(second().querySelector('.fp-pending-step').textContent, 'Z');
      assert.equal(f.view.end(OTHER.id), false);
      assert.equal(f.view.retrying, null);
      assert.equal(second().querySelector('.fp-pending-progress'), null);
      assert.equal(f.control(second(), 'retry').disabled, false);
      // This page's own retry: the announcement changes nothing, and its end is this page's.
      f.control(f.items()[0], 'retry').click();
      f.view.step({ type: 'avit_item', writebackRetry: KEPT.id, stage: 'resolving', detail: 'X' });
      f.view.begin(KEPT.id);
      assert.equal(f.view.started, KEPT.id);
      assert.equal(f.items()[0].querySelector('.fp-pending-step').textContent, 'X');
      assert.equal(f.view.end(KEPT.id), true);
      assert.equal(f.view.started, null);
      assert.equal(f.view.retrying, null);
      for (const id of [undefined, '', 7]) assert.equal(f.view.end(id), false);
      f.view.begin('');
      assert.equal(f.view.retrying, null);
    },
  );

  it(
    'Scenario: Given focus in the panel, when its last kept review goes, then focus moves to ' +
      'the page’s fallback control; focus elsewhere on the page stays where it is',
    () => {
      // Discarded: the focused Discard button is removed with its item.
      const discarded = panel();
      discarded.view.render([KEPT], null);
      const drop = discarded.control(discarded.items()[0], 'discard');
      drop.focus();
      drop.click();
      discarded.view.render([], null);
      assert.equal(discarded.root.hidden, true);
      assert.equal(discarded.document.activeElement, discarded.fallback);
      // Retried: the heading took focus from the disabled button, and the panel hides it.
      const retried = panel();
      retried.view.render([KEPT], null);
      const again = retried.control(retried.items()[0], 'retry');
      again.focus();
      again.click();
      assert.equal(retried.document.activeElement, retried.root.querySelector('h2'));
      retried.view.end(KEPT.id);
      assert.equal(retried.document.activeElement, retried.root.querySelector('h2'));
      retried.view.render([], null);
      assert.equal(retried.document.activeElement, retried.fallback);
      // A record link that had focus keeps it while its item stays (a retry's steps redraw the
      // list); when its item goes, the heading takes it while items remain.
      const linked = panel();
      linked.view.render([KEPT, OTHER], OTHER.id);
      linked.items()[0].querySelector('a').focus();
      linked.view.step({
        type: 'avit_item',
        writebackRetry: OTHER.id,
        stage: 'resolving',
        detail: 'Z',
      });
      assert.equal(linked.document.activeElement, linked.items()[0].querySelector('a'));
      linked.view.render([KEPT, OTHER], null);
      assert.equal(linked.document.activeElement, linked.items()[0].querySelector('a'));
      linked.view.render([OTHER], null);
      assert.equal(linked.document.activeElement, linked.root.querySelector('h2'));
      const away = panel();
      away.view.render([KEPT], null);
      away.elsewhere.focus();
      away.view.render([], null);
      assert.equal(away.document.activeElement, away.elsewhere);
    },
  );
});

describe('Feature: a retry’s steps never start or distort a run in the run view', () => {
  const step = (avit, fields = {}) => ({
    type: 'avit_item',
    avit,
    writebackRetry: KEPT.id,
    at: '2026-12-11T10:00:00.000Z',
    ...fields,
  });
  const done = avit =>
    step(avit, {
      stage: 'done',
      detail: 'Report attached to the AVIT in ServiceNow (not kept locally)',
      disposition: 'FALSE POSITIVE',
      outcome: { attached: true, closed: true },
      done: true,
      result: 'closed',
    });
  const counts = f => f.results.querySelector('#fpreview-counts')?.textContent;

  it('Scenario: Given no run shown, when retry steps arrive, then nothing is shown or stored', () => {
    const f = panel();
    f.run.handle(step('AVIT0000009', { stage: 'resolving', detail: 'Retrying' }));
    f.run.handle(done('AVIT0000009'));
    assert.equal(f.run.running, false);
    assert.equal(f.run.runId, null);
    assert.equal(f.results.querySelector('#fpreview-run').classList.contains('hidden'), true);
    assert.equal(f.results.querySelectorAll('.avit-card').length, 0);
  });

  const finished = [
    { type: 'fp_run_start', runId: 'r', avits: ['AVIT0000001', 'AVIT0000002'], sctasks: [] },
    { type: 'avit_batch_start', avits: ['AVIT0000001', 'AVIT0000002'] },
    {
      type: 'avit_item',
      avit: 'AVIT0000001',
      stage: 'error',
      detail: 'The ServiceNow update did not complete: timed out.',
      disposition: 'FALSE POSITIVE',
      writeback: { id: KEPT.id, expiresAt: KEPT.expiresAt },
      done: true,
      result: 'error',
    },
    { type: 'avit_item', avit: 'AVIT0000002', stage: 'done', done: true, result: 'noted' },
    { type: 'avit_batch_complete' },
  ].map((event, index) => ({ ...event, at: new Date(Date.UTC(2026, 11, 11, 9, 0, index)) }));
  const stamped = events => JSON.parse(JSON.stringify(events));

  it(
    'Scenario: Given a finished run, when a retry of an AVIT from an earlier run reports, ' +
      'then the run keeps its own cards and counts and stays finished',
    () => {
      const f = panel();
      for (const event of stamped(finished)) f.run.handle(event);
      const before = counts(f);
      f.run.handle(step('AVIT0000009', { stage: 'resolving', detail: 'Retrying' }));
      f.run.handle(done('AVIT0000009'));
      assert.equal(counts(f), before);
      assert.equal(f.results.querySelectorAll('.avit-card').length, 2);
      assert.equal(f.run.running, false);
    },
  );

  it(
    'Scenario: Given a finished run, when the retry of one of its AVITs succeeds, then its card ' +
      'shows the new result and the run stays finished; a replay of the same log draws the same',
    () => {
      const f = panel();
      const events = stamped([
        ...finished,
        step('AVIT0000001', { stage: 'resolving', detail: 'Retrying the ServiceNow update' }),
        done('AVIT0000001'),
        step('AVIT0000009', { stage: 'resolving', detail: 'Another AVIT' }),
      ]);
      for (const event of events) f.run.handle(event);
      const card = f.results.querySelector('#avit-AVIT0000001');
      assert.equal(card.dataset.result, 'closed');
      assert.equal(card.querySelector('.avit-stage').textContent, 'Done');
      assert.match(counts(f), /^2 \/ 2 · 1 closed · 1 noted · 0 errors/);
      assert.equal(f.run.running, false);
      const fresh = panel();
      fresh.run.replay(stamped(events));
      assert.deepEqual(snapshot(fresh.results), snapshot(f.results));
    },
  );

  const failed = avit =>
    step(avit, {
      stage: 'error',
      detail: 'Timed out. The finished review was kept: retry its ServiceNow update.',
      disposition: 'FALSE POSITIVE',
      writeback: { id: KEPT.id, expiresAt: KEPT.expiresAt },
      done: true,
      result: 'error',
    });
  // A later run that reviewed AVIT0000001 again: TRUE POSITIVE, noted, ServiceNow updated.
  const again = [
    { type: 'fp_run_start', runId: 'r2', avits: ['AVIT0000001'], sctasks: [] },
    { type: 'avit_batch_start', avits: ['AVIT0000001'] },
    {
      type: 'avit_item',
      avit: 'AVIT0000001',
      stage: 'done',
      detail: 'Report attached to the AVIT in ServiceNow (not kept locally)',
      disposition: 'TRUE POSITIVE',
      done: true,
      result: 'noted',
    },
    { type: 'avit_batch_complete' },
  ].map((event, index) => ({ ...event, at: new Date(Date.UTC(2026, 11, 11, 11, 0, index)) }));

  it(
    'Scenario: Given a run that reviewed an AVIT again, when a retry of the review an earlier ' +
      'run kept of that AVIT reports, then the run’s card and counts stay its own, live and in ' +
      'a replay, and the retry is not stored with the run',
    () => {
      const f = panel();
      for (const event of stamped(again)) f.run.handle(event);
      const before = snapshot(f.results);
      f.run.handle(step('AVIT0000001', { stage: 'resolving', detail: 'Retrying' }));
      f.run.handle(failed('AVIT0000001'));
      assert.deepEqual(snapshot(f.results), before);
      const card = f.results.querySelector('#avit-AVIT0000001');
      assert.equal(card.dataset.result, 'noted');
      assert.equal(card.querySelector('.avit-disposition').textContent, 'TRUE POSITIVE');
      assert.match(counts(f), /^1 \/ 1 · 0 closed · 1 noted · 0 errors/);
      const stored = JSON.parse(f.storage.getItem('threatlint.fpreview.run.v1'));
      assert.equal(stored.length, again.length);
      assert.equal(
        stored.some(event => event.writebackRetry),
        false,
      );
      const fresh = panel();
      fresh.run.replay(
        stamped([
          ...again,
          step('AVIT0000001', { stage: 'resolving', detail: 'Retrying' }),
          failed('AVIT0000001'),
        ]),
      );
      assert.deepEqual(snapshot(fresh.results), before);
    },
  );

  it(
    'Scenario: Given a card whose review was kept, when a retry fails again and a later one ' +
      'updates ServiceNow, then the card follows both, and steps of that review after it was ' +
      'removed change nothing',
    () => {
      const f = panel();
      for (const event of stamped(finished)) f.run.handle(event);
      const card = f.results.querySelector('#avit-AVIT0000001');
      f.run.handle(step('AVIT0000001', { stage: 'resolving', detail: 'Retrying' }));
      f.run.handle(failed('AVIT0000001'));
      assert.equal(card.dataset.result, 'error');
      assert.match(counts(f), /· 1 noted · 1 error$/);
      // Kept again (writeback names the same review): the next retry still reaches the card.
      f.run.handle(step('AVIT0000001', { stage: 'resolving', detail: 'Retrying again' }));
      f.run.handle(done('AVIT0000001'));
      assert.equal(card.dataset.result, 'closed');
      assert.match(counts(f), /^2 \/ 2 · 1 closed · 1 noted · 0 errors/);
      const shown = snapshot(f.results);
      f.run.handle(failed('AVIT0000001'));
      assert.deepEqual(snapshot(f.results), shown);
    },
  );

  it(
    'Scenario: Given a page that replays the run while a retry of one of its reviews is ' +
      'updating ServiceNow, when the retry’s last step arrives live, then the card leaves ' +
      'Updating ServiceNow for its new result',
    () => {
      const f = panel();
      f.run.replay(
        stamped([...finished, step('AVIT0000001', { stage: 'resolving', detail: 'Retrying' })]),
      );
      const card = f.results.querySelector('#avit-AVIT0000001');
      assert.equal(card.querySelector('.avit-stage').textContent, 'Updating ServiceNow');
      f.run.handle(done('AVIT0000001'));
      assert.equal(card.querySelector('.avit-stage').textContent, 'Done');
      assert.equal(card.dataset.result, 'closed');
      assert.equal(f.run.running, false);
    },
  );
});

/**
 * The booted Workbench shell (helpers/shell-fixture.cjs) with the run view and the panel loaded
 * into its page first, as index.html loads them before app.js, and its runner socket open.
 */
async function workbench({ configured = true } = {}) {
  const f = await bootShell({
    seam: 'load',
    confirm: true,
    preferences: { provider: 'lmstudio', models: { lmstudio: 'fixture-model' } },
    snowSaved: configured
      ? { instance: INSTANCE, clientId: 'fixture-client', hasSecret: true }
      : {},
    beforeShell: window => {
      window.ThreatlintPlatformControls.integer = integer;
    },
  });
  loadWithKernel('fpreview-run.js', f.context);
  loadWithKernel('fpreview-pending.js', f.context);
  const app = f.workbench.createWorkbench(f.context);
  app.start();
  await f.flush();
  f.node('snow-aws-profile').value = ' fixture-profile ';
  const socket = f.sockets[0];
  socket.open();
  await f.flush();
  const root = f.node('fpreview-pending');
  const items = () => root.querySelectorAll('.fp-pending-item');
  const control = (item, action) =>
    item.querySelectorAll('button').find(b => b.dataset.action === action);
  const actions = () => socket.sent.map(message => message.action);
  const asks = () => actions().filter(action => action === 'avit_writeback_list').length;
  const receive = event => socket.receive(event);
  return { ...f, app, socket, root, items, control, actions, asks, receive };
}

/** The Workbench's answer to the attach when it runs no review set. */
const LIMITS = { sets: 4, slots: 8 };
const NO_SETS = { type: 'avit_runs', runs: [], limits: LIMITS };
/** One ServiceNow review set, as the Workbench lists it and as it announces its start. */
const SET_RUNNING = {
  runId: 'set-1',
  seq: 1,
  label: '',
  name: 'Set 1',
  kind: 'servicenow',
  origin: 'page',
  status: 'running',
  active: true,
  createdAt: '2026-12-11T09:00:00.000Z',
  finishedAt: null,
  input: { avits: 1, sctasks: 0, issts: 0 },
  preview: [KEPT.avit],
  total: 1,
  done: 0,
  results: { closed: 0, noted: 0, blocked: 0, error: 0, skipped: 0 },
  groups: { total: 0, done: 0 },
  shared: 0,
  execution: { maxConcurrency: 3 },
  model: 'fixture-model',
  error: null,
};
const SET_START = {
  type: 'fp_run_start',
  at: '2026-12-11T09:00:00.000Z',
  runId: SET_RUNNING.runId,
  seq: 1,
  label: '',
  origin: 'page',
  avits: [KEPT.avit],
  sctasks: [],
  issts: [],
  execution: { maxConcurrency: 3 },
};

describe('Feature: the Workbench asks for, retries and reports kept reviews', () => {
  it(
    'Scenario: Given the runner socket opens, when the review sets list answers the attach, ' +
      'then the page asks for the kept reviews and shows them only when there are some',
    async () => {
      const f = await workbench();
      assert.deepEqual(f.actions(), ['avit_runs_attach', 'scanner_runs_attach']);
      f.receive(NO_SETS);
      assert.deepEqual(f.actions(), [
        'avit_runs_attach',
        'scanner_runs_attach',
        'avit_writeback_list',
      ]);
      // index.html ships the panel hidden; the stand-in is hidden once the panel is created.
      assert.equal(f.root.hidden, true);
      f.receive({ type: 'avit_writeback_pending', items: [], retrying: null });
      assert.equal(f.root.hidden, true);
      f.receive({ type: 'avit_writeback_pending', items: [KEPT, OTHER], retrying: null });
      assert.equal(f.root.hidden, false);
      assert.equal(f.items().length, 2);
      assert.equal(f.control(f.items()[0], 'retry').disabled, false);
    },
  );

  it(
    'Scenario: Given kept reviews, when Retry update is pressed, then the retry carries the ' +
      'same AWS profile and ServiceNow values a review set sends, the other kept reviews wait ' +
      'for it, and a review set can start beside it',
    async () => {
      const f = await workbench();
      f.receive({ type: 'avit_writeback_pending', items: [KEPT, OTHER], retrying: null });
      f.control(f.items()[0], 'retry').click();
      const retry = f.socket.sent.at(-1);
      assert.equal(retry.action, 'retry_avit_writeback');
      assert.equal(retry.id, KEPT.id);
      assert.equal(retry.awsProfile, 'fixture-profile');
      assert.deepEqual(Object.keys(retry).sort(), ['action', 'awsProfile', 'id', 'servicenow']);
      assert.equal(f.control(f.items()[1], 'retry').disabled, true);
      f.node('fpreview-avits').value = 'AVIT0000003';
      f.submit('fpreview-form');
      await f.flush();
      const run = f.socket.sent.find(message => message.action === 'run_avit_batch');
      assert.ok(run, 'the set starts while the retry runs');
      assert.equal(f.app.state.fpPending.retrying, KEPT.id);
      assert.equal(retry.awsProfile, run.awsProfile);
      assert.deepEqual(retry.servicenow, run.servicenow);
    },
  );

  it(
    'Scenario: Given a kept review whose update may already be applied, when the user confirms ' +
      'Retry update, then the retry tells the Workbench it was confirmed',
    async () => {
      const f = await workbench();
      f.receive({
        type: 'avit_writeback_pending',
        items: [{ ...KEPT, outcomeUnknown: true }],
        retrying: null,
      });
      f.control(f.items()[0], 'retry').click();
      const retry = f.socket.sent.at(-1);
      assert.equal(retry.action, 'retry_avit_writeback');
      assert.equal(retry.confirmed, true);
      assert.match(f.confirmations.at(-1), /may already have applied part of this update/);
    },
  );

  it(
    'Scenario: Given ServiceNow is not configured, when Retry update is pressed, then nothing ' +
      'is sent, since that update would fail in a way that removes the kept review',
    async () => {
      const f = await workbench({ configured: false });
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.control(f.items()[0], 'retry').click();
      await f.flush();
      assert.equal(f.actions().includes('retry_avit_writeback'), false);
      assert.equal(f.app.state.fpPending.retrying, null);
      assert.match(f.toast(), /Configure ServiceNow/);
    },
  );

  it(
    'Scenario: Given a review set in progress, when the panel shows, then Retry update and ' +
      'Discard still act and the set’s end asks for the list again; given no connection, ' +
      'then they are disabled and the panel says why',
    async () => {
      const f = await workbench();
      f.receive({ type: 'avit_runs', runs: [SET_RUNNING], limits: LIMITS });
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.receive(SET_START);
      assert.equal(f.control(f.items()[0], 'retry').disabled, false);
      assert.equal(f.control(f.items()[0], 'discard').disabled, false);
      const before = f.asks();
      f.receive({ type: 'avit_batch_complete', at: SET_START.at, runId: SET_START.runId });
      assert.equal(f.asks(), before + 1);
      assert.equal(f.control(f.items()[0], 'retry').disabled, false);
      const retry = f.control(f.items()[0], 'retry');
      retry.focus();
      f.socket.close();
      assert.equal(f.control(f.items()[0], 'retry').disabled, true);
      assert.equal(f.control(f.items()[0], 'discard').disabled, true);
      assert.match(f.root.querySelector('.fp-pending-status').textContent, /available when/);
      assert.equal(f.document.activeElement, f.root.querySelector('h2'));
    },
  );

  it(
    'Scenario: Given a retry this page started, when its connection closes and the new one ' +
      'hears the Workbench still runs it, then the page still follows it and reports how it ' +
      'ended; when it ended meanwhile, the page stops waiting; and no page polls for the list',
    async () => {
      const f = await workbench();
      const reconnect = () => {
        f.reconnects().at(-1).callback();
        const socket = f.sockets.at(-1);
        socket.open();
        assert.ok(socket.sent.some(message => message.action === 'avit_runs_attach'));
        socket.receive(NO_SETS);
        assert.equal(socket.sent.at(-1).action, 'avit_writeback_list');
        return socket;
      };
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.control(f.items()[0], 'retry').click();
      assert.equal(f.app.state.fpPending.retrying, KEPT.id);
      f.socket.close();
      const socket = reconnect();
      assert.notEqual(socket, f.socket);
      socket.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: KEPT.id });
      assert.equal(f.app.state.fpPending.retrying, KEPT.id);
      assert.equal(f.app.state.fpPending.started, KEPT.id);
      // The attach made this connection one the Workbench tells when the retry ends.
      socket.receive({
        type: 'avit_writeback_done',
        id: KEPT.id,
        avit: KEPT.avit,
        updated: true,
        kept: false,
        stage: 'done',
        result: 'closed',
      });
      assert.equal(f.toast(), 'AVIT0000001: ServiceNow updated');
      assert.equal(f.app.state.fpPending.retrying, null);
      assert.equal(socket.sent.at(-1).action, 'avit_writeback_list');
      socket.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.control(f.items()[0], 'retry').click();
      assert.equal(f.app.state.fpPending.started, KEPT.id);
      socket.close();
      const later = reconnect();
      later.receive({ type: 'avit_writeback_pending', items: [], retrying: null });
      assert.equal(f.app.state.fpPending.started, null);
      assert.equal(f.app.state.fpPending.retrying, null);
      assert.equal(f.root.hidden, true);
      assert.equal(f.toast(), 'AVIT0000001: ServiceNow updated', 'nothing more to report here');
      // Every attached page hears a retry start and end, so none asks for the list on a timer.
      assert.deepEqual(
        f.timers.filter(timer => ![3000, 4000, 8500].includes(timer.delay)),
        [],
        'only reconnects and toasts are scheduled',
      );
    },
  );

  it(
    'Scenario: Given the events that change what is kept, when each arrives, then the page ' +
      'asks for the list again, and a failed list is not asked for in a loop',
    async () => {
      const f = await workbench();
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      const start = f.asks();
      f.receive({
        type: 'avit_item',
        avit: 'AVIT0000001',
        stage: 'error',
        done: true,
        writeback: { id: KEPT.id, expiresAt: KEPT.expiresAt },
      });
      assert.equal(f.asks(), start + 1);
      // Another page's discard: this page only drops it from its list.
      f.receive({ type: 'avit_writeback_discarded', id: KEPT.id });
      assert.equal(f.asks(), start + 2);
      assert.notEqual(f.toast(), 'The kept review of AVIT0000001 was discarded.');
      f.receive({ type: 'avit_writeback_error', id: KEPT.id, message: 'Gone' });
      assert.equal(f.asks(), start + 3);
      f.receive({ type: 'avit_writeback_error', message: 'Unreadable' });
      assert.equal(f.asks(), start + 3);
      assert.equal(f.toast(), 'Unreadable');
      // A newer review of a kept AVIT replaces the kept one; a review of another AVIT does not.
      f.receive({ type: 'avit_item', avit: 'AVIT0000009', stage: 'done', done: true });
      assert.equal(f.asks(), start + 3);
      f.receive({ type: 'avit_item', avit: 'AVIT0000001', stage: 'resolving' });
      assert.equal(f.asks(), start + 3);
      f.receive({ type: 'avit_item', avit: 'AVIT0000001', stage: 'done', done: true });
      assert.equal(f.asks(), start + 4);
      // A retry's last step that kept the review again: its avit_writeback_done asks instead.
      f.receive({
        type: 'avit_item',
        avit: 'AVIT0000001',
        writebackRetry: KEPT.id,
        stage: 'error',
        done: true,
        writeback: { id: KEPT.id, expiresAt: KEPT.expiresAt },
      });
      assert.equal(f.asks(), start + 4);
      f.control(f.items()[0], 'discard').click();
      assert.equal(f.socket.sent.at(-1).action, 'discard_avit_writeback');
      assert.equal(f.socket.sent.at(-1).id, KEPT.id);
      assert.match(f.confirmations.at(-1), /AVIT0000001.*cannot be recovered/);
    },
  );

  it(
    'Scenario: Given each way a retry this page started ends, when it is reported, then the ' +
      'toast says whether ServiceNow was updated and what became of the kept review, and the ' +
      'list is asked for again',
    async () => {
      const f = await workbench();
      // The server's own note (web/lib/avit-review.cjs), which app.js strips from the toast.
      const note = KEPT_NOTE;
      const cases = [
        [
          { updated: true, kept: false, stage: 'done', result: 'closed' },
          'AVIT0000001: ServiceNow updated',
          'news',
        ],
        [
          { updated: true, kept: false, stage: 'done', result: 'noted', detail: 'Attached' },
          'AVIT0000001: ServiceNow updated',
          'news',
        ],
        [
          {
            updated: true,
            kept: false,
            stage: 'rule-not-tuned',
            result: 'closed',
            detail: 'Rule not tuned',
          },
          'AVIT0000001: ServiceNow updated. Rule not tuned',
          'news',
        ],
        [
          // The report and work note were written; only the fix could not be validated.
          {
            updated: true,
            kept: false,
            stage: 'error',
            result: 'error',
            detail:
              'Report attached, but evidence investigation could not produce a validated fix: ' +
              'patch did not apply',
          },
          'AVIT0000001: ServiceNow updated. Report attached, but evidence investigation could ' +
            'not produce a validated fix: patch did not apply',
          'warning',
        ],
        [
          {
            updated: false,
            kept: true,
            stage: 'error',
            result: 'error',
            detail: `Timed out. ${note}`,
          },
          'AVIT0000001: ServiceNow was still not updated; the review is still kept. Timed out.',
          'error',
        ],
        [
          { updated: false, kept: true, stage: 'error', result: 'error', detail: note },
          'AVIT0000001: ServiceNow was still not updated; the review is still kept.',
          'error',
        ],
        [
          { updated: false, kept: false, stage: 'error', result: 'error', detail: 'Not found' },
          'AVIT0000001: the kept review is no longer available.',
          'error',
        ],
        [
          // The update may have reached ServiceNow: the toast does not say it did not.
          {
            updated: false,
            kept: true,
            stage: 'error',
            result: 'error',
            detail: `Timed out. ServiceNow may or may not have applied this PATCH; check the record before retrying. ${note}`,
          },
          'AVIT0000001: ServiceNow did not confirm the update; the review is still kept. Timed out. ServiceNow may or may not have applied this PATCH; check the record before retrying.',
          'error',
        ],
        [
          // An earlier attempt may have reached ServiceNow, though this one failed before it.
          {
            updated: false,
            kept: true,
            outcomeUnknown: true,
            stage: 'error',
            result: 'error',
            detail: `Could not get a ServiceNow token. ${note}`,
          },
          'AVIT0000001: ServiceNow did not confirm the update; the review is still kept. Could not get a ServiceNow token.',
          'error',
        ],
        [
          // Updated, but its kept copy could not be removed: it stays listed, to be discarded.
          { updated: true, kept: true, stage: 'done', result: 'closed' },
          'AVIT0000001: ServiceNow updated, but the kept review could not be removed. Discard it; do not retry it.',
          'warning',
        ],
      ];
      for (const [outcome, message, kind] of cases) {
        const before = f.socket.sent.length;
        f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
        f.control(f.items()[0], 'retry').click();
        assert.equal(f.app.state.fpPending.retrying, KEPT.id);
        f.receive({ type: 'avit_writeback_started', id: KEPT.id, avit: KEPT.avit });
        f.receive({ type: 'avit_writeback_done', id: KEPT.id, avit: KEPT.avit, ...outcome });
        assert.equal(f.toast(), message);
        const classes = f.node('toast').classList;
        assert.deepEqual(
          [classes.contains('error'), classes.contains('warning')],
          [kind === 'error', kind === 'warning'],
          message,
        );
        assert.equal(f.app.state.fpPending.retrying, null);
        assert.deepEqual(
          f.socket.sent.slice(before).map(sent => sent.action),
          ['retry_avit_writeback', 'avit_writeback_list'],
        );
      }
    },
  );

  it(
    'Scenario: Given a retry another page started, when the Workbench announces it, reports ' +
      'its steps and its end, then this page shows it in progress, toasts nothing, and asks ' +
      'for the list again when it ends',
    async () => {
      const f = await workbench();
      f.receive(NO_SETS);
      f.receive({ type: 'avit_writeback_pending', items: [KEPT, OTHER], retrying: null });
      const shown = f.toast();
      const at = '2026-12-11T10:00:00.000Z';
      f.receive({ type: 'avit_writeback_started', at, id: KEPT.id, avit: KEPT.avit });
      assert.equal(f.app.state.fpPending.retrying, KEPT.id);
      assert.equal(f.app.state.fpPending.started, null);
      assert.ok(f.items()[0].querySelector('.fp-pending-progress'));
      for (const item of f.items())
        for (const control of item.querySelectorAll('button')) assert.equal(control.disabled, true);
      f.receive({
        type: 'avit_item',
        avit: KEPT.avit,
        writebackRetry: KEPT.id,
        stage: 'resolving',
        detail: 'Retrying the ServiceNow update with the kept review.',
      });
      assert.match(f.items()[0].querySelector('.fp-pending-step').textContent, /Retrying/);
      assert.equal(f.node('review-sets-running').children.length, 0);
      assert.equal(f.node('fpreview-results').children.length, 0);
      assert.equal(f.node('fpreview-start').disabled, false);
      const asks = f.asks();
      f.receive({
        type: 'avit_writeback_done',
        id: KEPT.id,
        avit: KEPT.avit,
        updated: false,
        kept: true,
        stage: 'error',
        result: 'error',
        detail: 'Timed out.',
      });
      assert.equal(f.toast(), shown);
      assert.equal(f.asks(), asks + 1);
      assert.equal(f.app.state.fpPending.retrying, null);
      assert.equal(f.control(f.items()[1], 'retry').disabled, false);
      // A retry that ended without a result, on another page: the same.
      f.receive({ type: 'avit_writeback_started', id: OTHER.id, avit: OTHER.avit });
      assert.equal(f.app.state.fpPending.retrying, OTHER.id);
      f.receive({
        type: 'avit_writeback_error',
        at: '2026-12-11T10:01:00.000Z',
        id: OTHER.id,
        avit: OTHER.avit,
        code: 'cli_failed',
        message: 'The CLI could not start',
      });
      assert.equal(f.toast(), shown);
      assert.equal(f.asks(), asks + 2);
      assert.equal(f.app.state.fpPending.retrying, null);
    },
  );

  it(
    'Scenario: Given a retry or discard this page asked for, when the Workbench refuses it, ' +
      'then the page shows the Workbench’s reason, stops waiting and asks for the list again',
    async () => {
      const f = await workbench();
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.control(f.items()[0], 'retry').click();
      const mismatch =
        'This review was kept for acme.service-now.com, but ServiceNow is now set to ' +
        'other.service-now.com. Set ServiceNow back to acme.service-now.com to retry it, or ' +
        'discard it.';
      const asks = f.asks();
      f.receive({
        type: 'avit_writeback_error',
        id: KEPT.id,
        code: 'instance_mismatch',
        message: mismatch,
      });
      assert.equal(f.toast(), mismatch);
      assert.equal(f.node('toast').classList.contains('error'), true);
      assert.equal(f.app.state.fpPending.retrying, null);
      assert.equal(f.asks(), asks + 1);
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.control(f.items()[0], 'discard').click();
      assert.equal(f.socket.sent.at(-1).action, 'discard_avit_writeback');
      f.receive({ type: 'avit_writeback_error', id: KEPT.id, code: 'busy', message: 'Wait' });
      assert.equal(f.toast(), 'Wait');
      assert.equal(f.asks(), asks + 2);
      // Answered once: a later error naming that review is not this page's to report.
      f.receive({ type: 'avit_writeback_error', id: KEPT.id, code: 'busy', message: 'Later' });
      assert.equal(f.toast(), 'Wait');
      assert.equal(f.asks(), asks + 3);
    },
  );

  it(
    'Scenario: Given focus in the panel, when the last kept review goes, then focus moves to ' +
      'New review set, whether or not a review set is in progress',
    async () => {
      const f = await workbench();
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      const drop = f.control(f.items()[0], 'discard');
      drop.focus();
      drop.click();
      f.receive({ type: 'avit_writeback_discarded', id: KEPT.id });
      // This page asked, so it says so.
      assert.equal(f.toast(), 'The kept review of AVIT0000001 was discarded.');
      f.receive({ type: 'avit_writeback_pending', items: [], retrying: null });
      assert.equal(f.root.hidden, true);
      assert.equal(f.document.activeElement, f.node('review-sets-new'));
      f.receive({ type: 'avit_runs', runs: [SET_RUNNING], limits: LIMITS });
      f.receive(SET_START);
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.control(f.items()[0], 'retry').focus();
      f.receive({ type: 'avit_writeback_pending', items: [], retrying: null });
      assert.equal(f.root.hidden, true);
      assert.equal(f.document.activeElement, f.node('review-sets-new'));
    },
  );

  it(
    'Scenario: Given a retry of a review no listed set kept, when its steps arrive, then the ' +
      'panel shows the latest one and no review set appears',
    async () => {
      const f = await workbench();
      f.receive(NO_SETS);
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.control(f.items()[0], 'retry').click();
      f.receive({
        type: 'avit_item',
        avit: KEPT.avit,
        writebackRetry: KEPT.id,
        stage: 'resolving',
        detail: 'Retrying the ServiceNow update with the kept review.',
      });
      assert.equal(
        f.items()[0].querySelector('.fp-pending-step').textContent,
        'Retrying the ServiceNow update with the kept review.',
      );
      assert.equal(f.node('review-sets-running').children.length, 0);
      assert.equal(f.node('review-sets-finished').children.length, 0);
      assert.equal(f.node('fpreview-results').children.length, 0);
      assert.equal(f.node('fpreview-start').disabled, false);
    },
  );

  it(
    'Scenario: Given a finished review set that kept a review, when the Workbench notes the ' +
      'retry’s steps in that set’s log, then the set’s card follows them and the set stays ' +
      'finished',
    async () => {
      const f = await workbench();
      f.receive({ type: 'avit_runs', runs: [SET_RUNNING], limits: LIMITS });
      f.receive(SET_START);
      f.receive({
        type: 'avit_item',
        at: SET_START.at,
        runId: SET_START.runId,
        avit: KEPT.avit,
        stage: 'error',
        detail: `Timed out. ${KEPT_NOTE}`,
        disposition: 'FALSE POSITIVE',
        writeback: { id: KEPT.id, expiresAt: KEPT.expiresAt },
        done: true,
        result: 'error',
      });
      f.receive({ type: 'avit_batch_complete', at: SET_START.at, runId: SET_START.runId });
      f.receive({
        type: 'avit_run_update',
        run: {
          ...SET_RUNNING,
          status: 'complete',
          active: false,
          finishedAt: SET_START.at,
          done: 1,
          results: { ...SET_RUNNING.results, error: 1 },
        },
      });
      f.receive({ type: 'avit_writeback_pending', items: [KEPT], retrying: null });
      f.control(f.items()[0], 'retry').click();
      f.receive({ type: 'avit_writeback_started', id: KEPT.id, avit: KEPT.avit });
      for (const stage of [
        { stage: 'resolving', detail: 'Retrying the ServiceNow update with the kept review.' },
        { stage: 'done', detail: 'AVIT closed', done: true, result: 'closed' },
      ])
        f.receive({
          type: 'avit_item',
          at: SET_START.at,
          runId: SET_START.runId,
          avit: KEPT.avit,
          writebackRetry: KEPT.id,
          disposition: 'FALSE POSITIVE',
          ...stage,
        });
      f.receive({
        type: 'avit_writeback_done',
        id: KEPT.id,
        avit: KEPT.avit,
        updated: true,
        kept: false,
        stage: 'done',
        result: 'closed',
      });
      f.node('review-sets-finished').querySelector('.review-set-main').click();
      const card = f.node('fpreview-results').querySelector(`#avit-${KEPT.avit}`);
      assert.equal(card.dataset.result, 'closed');
      assert.equal(card.querySelector('.avit-stage').textContent, 'Done');
      assert.equal(f.node('review-sets-running').children.length, 0);
      assert.equal(f.toast(), 'AVIT0000001: ServiceNow updated');
    },
  );
});
