'use strict';

/**
 * Feature tests for the finding-triage run view's replay and restore (web/public/fpreview-run.js).
 *
 * Live application (handle, one event at a time) is the reference: replaying the server's log, or
 * restoring this session's stored copy, must leave exactly the DOM live application leaves, down
 * to the Text nodes and the log's scroll position. Event sequences are generated from fixed
 * seeds, so a failure names a seed that reproduces it.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  createDocument,
  createStorage,
  descendants,
  loadWithKernel,
} = require('./helpers/dom.cjs');
const { snapshot } = require('./helpers/dom-snapshot.cjs');

const STORE_KEY = 'threatlint.fpreview.run.v1';
const ROW = 20;
const HEIGHT = 200;

/**
 * Gives #fpreview-run-log the scroll geometry a browser would: each entry is ROW high in a
 * HEIGHT-high box, and the position never passes the last entry. While the section has the class
 * hidden or a details element around the log is closed, the log is not laid out: its scrollHeight
 * and clientHeight are 0, a scrollTop write does nothing, and the position it had is lost, as when
 * a browser stops rendering an element.
 */
function viewport(root) {
  const log = root.querySelector('#fpreview-run-log');
  const around = [];
  for (let node = log.parentNode; node; node = node.parentNode) around.push(node);
  const shown = () =>
    around.every(
      node => !node.classList.contains('hidden') && !(node.tagName === 'DETAILS' && !node.open),
    );
  let top = 0;
  const lost = () => {
    if (!shown()) top = 0;
  };
  for (const node of around) {
    let className = node.className;
    Object.defineProperty(node, 'className', {
      configurable: true,
      enumerable: true,
      get: () => className,
      set: value => {
        className = String(value);
        lost();
      },
    });
    if (node.tagName !== 'DETAILS') continue;
    let open = node.open;
    Object.defineProperty(node, 'open', {
      configurable: true,
      get: () => open,
      set: value => {
        open = value;
        lost();
      },
    });
  }
  const reads = { scrollHeight: 0 };
  const lowest = () => Math.max(0, log.childElementCount * ROW - HEIGHT);
  Object.defineProperties(log, {
    scrollHeight: {
      configurable: true,
      get: () => {
        reads.scrollHeight++;
        return shown() ? log.childElementCount * ROW : 0;
      },
    },
    clientHeight: { configurable: true, get: () => (shown() ? HEIGHT : 0) },
    scrollTop: {
      configurable: true,
      get: () => {
        lost();
        top = Math.min(top, lowest());
        return top;
      },
      set: value => {
        top = shown() ? Math.max(0, Math.min(Number(value), lowest())) : 0;
      },
    },
  });
  return { log, reads, lowest };
}

function client(entries = new Map()) {
  const document = createDocument({ autoCreate: true });
  const root = document.createElement('main');
  const mounted = id => descendants(root, element => element.id === id)[0];
  const node = id => mounted(id) || document.nodes.get(id) || document.register(id);
  Object.assign(document, { getElementById: node, querySelector: node });
  const storage = createStorage(entries);
  const window = new EventTarget();
  window.ThreatlintProfile = { sessionStorage: storage };
  loadWithKernel('fpreview-run.js', {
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
  });
  const run = window.ThreatlintFpRun.create(root);
  return { root, run, entries, node, ...viewport(root) };
}

const copy = events => JSON.parse(JSON.stringify(events));
const picture = f => ({ dom: snapshot(f.root), scrollTop: f.log.scrollTop });

/** Live application: the page handles each event as it arrives. */
function live(events) {
  const f = client();
  for (const event of copy(events)) f.run.handle(event);
  return f;
}

// ── Generated sequences ──

function mulberry32(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = Math.imul(state ^ (state >>> 15), 1 | state);
    value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}

const ENDINGS = [
  'complete',
  'cancelled',
  'batch-error',
  'interrupted',
  'running',
  'complete-then-running',
  'complete-then-error',
];

function sequence(seed) {
  const random = mulberry32(seed);
  const chance = probability => random() < probability;
  const pick = list => list[Math.floor(random() * list.length)];
  const ids = (prefix, count) =>
    Array.from(
      { length: count },
      (_, index) => `${prefix}${String(seed * 10 + index).padStart(7, '0')}`,
    );
  const avits = ids('AVIT', 2 + Math.floor(random() * 7));
  const tasks = chance(0.5) ? ids('SCTASK', 1 + Math.floor(random() * 2)) : [];
  const execution = { maxConcurrency: 1 + Math.floor(random() * 8) };
  const events = [];
  const push = event =>
    events.push({
      ...event,
      at: new Date(Date.UTC(2026, 0, 1, 0, 0, events.length)).toISOString(),
    });
  push({
    type: 'fp_run_start',
    runId: `run-${seed}`,
    avits: tasks.length ? [] : avits,
    sctasks: tasks,
    ...(chance(0.5) ? { model: 'fixture-model' } : {}),
    execution,
  });
  for (const sctask of tasks) {
    push({ type: 'sctask_item', sctask, stage: 'expanding', detail: 'Reading the task' });
    const own = avits.filter(
      (_, index) => index % tasks.length === tasks.indexOf(sctask) || chance(0.2),
    );
    push({
      type: 'sctask_item',
      sctask,
      stage: 'reviewing',
      avits: own,
      shared: chance(0.3) ? own.slice(0, 1) : [],
    });
  }
  const truncated = chance(0.2)
    ? { reviewed: avits.length, total: avits.length + 2, skipped: ids('AVIT9', 2) }
    : null;
  push({
    type: 'avit_batch_start',
    avits,
    sctasks: tasks,
    execution: chance(0.5) ? { maxConcurrency: 1 + Math.floor(random() * 8) } : execution,
    ...(truncated ? { truncated, max: avits.length } : {}),
  });
  const steps = 3 + Math.floor(random() * 70);
  for (let step = 0; step < steps; step++) {
    const avit = pick(avits);
    const roll = random();
    if (roll < 0.35)
      push({
        type: 'avit_item',
        avit,
        tool: pick(['grep', 'read_file', 'list_files']),
        ...(chance(0.2) ? { repeat: 3 } : {}),
      });
    else if (roll < 0.6)
      push({
        type: 'avit_item',
        avit,
        stage: pick([
          'queued',
          'fetching',
          'checkout',
          'triage',
          'reported',
          'resolving',
          'fix-pr',
          'info',
        ]),
        ...(chance(0.5) ? { detail: `detail ${step} <b>text</b>` } : {}),
        ...(chance(0.3) ? { disposition: pick(['FALSE POSITIVE', 'TRUE POSITIVE']) } : {}),
        ...(chance(0.2) ? { action: pick(['attached', 'noted', 'warning', 'semgrep']) } : {}),
      });
    else if (roll < 0.75)
      push({
        type: 'avit_item',
        avit,
        done: true,
        stage: pick(['done', 'blocked', 'error', 'cancelled', 'skipped', 'rule-not-tuned']),
        ...(chance(0.6)
          ? { result: pick(['closed', 'noted', 'blocked', 'error', 'skipped']) }
          : {}),
        ...(chance(0.4)
          ? {
              outcome: {
                attached: true,
                closed: chance(0.5),
                semgrep: ['! Rule not tuned: fixture'],
              },
            }
          : {}),
        ...(chance(0.2) ? { pullRequest: { status: 'skipped', reason: 'fixture reason' } } : {}),
      });
    else if (roll < 0.8)
      push({ type: 'avit_item', avit, action: 'cleanup-warning', detail: 'cleanup' });
    else if (roll < 0.85)
      push({
        type: 'avit_item',
        avit,
        stage: 'triage',
        url: chance(0.5)
          ? 'https://fixture.service-now.com/nav_to.do?uri=fixture'
          : 'http://fixture.service-now.com/elsewhere',
      });
    else if (tasks.length)
      push({
        type: 'sctask_item',
        sctask: pick(tasks),
        stage: pick(['reviewing', 'resolving', 'done', 'error', 'queued']),
        ...(chance(0.4) ? { done: true, result: pick(['closed', 'noted', 'error']) } : {}),
      });
  }
  const ending = ENDINGS[seed % ENDINGS.length];
  const complete = { type: 'avit_batch_complete' };
  if (ending === 'complete' || ending.startsWith('complete-')) push(complete);
  if (ending === 'cancelled') push({ ...complete, cancelled: true });
  if (ending === 'batch-error' || ending === 'complete-then-error')
    push({ type: 'avit_batch_error', message: 'Runner failed <untrusted>' });
  if (ending === 'interrupted') push({ type: 'fp_interrupted', detail: 'Connection closed' });
  if (ending === 'complete-then-running') {
    push({ type: 'avit_batch_start', avits, execution });
    push({ type: 'avit_item', avit: avits[0], stage: 'triage' });
    push({ type: 'avit_item', avit: avits[0], tool: 'grep' });
  }
  return events;
}

// ── Named sequences for the cases a deferred summary or chip could get wrong ──

const at = index => new Date(Date.UTC(2026, 0, 2, 0, 0, index)).toISOString();
const stamp = events => events.map((event, index) => ({ ...event, at: at(index) }));
const AVITS = ['AVIT0000001', 'AVIT0000002', 'AVIT0000003'];
const TASK = 'SCTASK0000001';
const opening = [
  {
    type: 'fp_run_start',
    runId: 'named',
    avits: [],
    sctasks: [TASK],
    execution: { maxConcurrency: 2 },
  },
  { type: 'sctask_item', sctask: TASK, stage: 'reviewing', avits: AVITS },
  { type: 'avit_batch_start', avits: AVITS, sctasks: [TASK] },
];
const many = count =>
  Array.from({ length: count }, (_, index) => ({
    type: 'avit_item',
    avit: AVITS[index % 3],
    stage: ['fetching', 'checkout', 'triage'][index % 3],
    detail: `step ${index}`,
  }));
const NAMED = {
  'a batch error while reviews are active': stamp([
    ...opening,
    { type: 'avit_item', avit: AVITS[0], stage: 'triage' },
    { type: 'avit_item', avit: AVITS[1], tool: 'grep' },
    { type: 'avit_batch_error', message: 'Runner failed' },
  ]),
  'an interruption while reviews are active': stamp([
    ...opening,
    { type: 'avit_item', avit: AVITS[0], stage: 'triage' },
    { type: 'fp_interrupted', detail: 'Connection closed' },
  ]),
  'a tool-only activation no later event touches': stamp([
    ...opening,
    { type: 'avit_item', avit: AVITS[2], tool: 'grep' },
    { type: 'avit_item', avit: AVITS[2], tool: 'read_file' },
  ]),
  'a completed run over forty events that runs again': stamp([
    ...opening,
    ...many(45),
    { type: 'avit_batch_complete' },
    { type: 'avit_batch_start', avits: AVITS },
    { type: 'avit_item', avit: AVITS[0], stage: 'triage' },
  ]),
  'a completed run over forty events that then fails': stamp([
    ...opening,
    ...many(45),
    { type: 'avit_batch_complete' },
    { type: 'avit_batch_error', message: 'Late failure' },
    { type: 'avit_item', avit: AVITS[1], stage: 'triage' },
  ]),
  'a completed run over forty events': stamp([
    ...opening,
    ...many(45),
    { type: 'avit_batch_complete' },
  ]),
  'a cancelled run': stamp([
    ...opening,
    { type: 'avit_item', avit: AVITS[0], stage: 'done', done: true, result: 'closed' },
    { type: 'avit_batch_complete', cancelled: true },
  ]),
  'a truncated batch': stamp([
    opening[0],
    {
      type: 'avit_batch_start',
      avits: AVITS,
      truncated: { reviewed: 3, total: 5, skipped: ['AVIT0000004', 'AVIT0000005'] },
      max: 3,
    },
    { type: 'avit_item', avit: AVITS[0], stage: 'done', done: true, result: 'noted' },
  ]),
  'a second run start in one log': stamp([
    ...opening,
    ...many(10),
    { type: 'fp_run_start', avits: AVITS.slice(0, 1), sctasks: [] },
    { type: 'avit_item', avit: AVITS[0], stage: 'triage' },
  ]),
  'a completed run over forty events, then two more run starts': stamp([
    ...opening,
    ...many(45),
    { type: 'avit_batch_complete' },
    { type: 'fp_run_start', avits: AVITS.slice(0, 2), sctasks: [], model: 'second' },
    { type: 'avit_item', avit: AVITS[1], stage: 'done', done: true, result: 'closed' },
    { type: 'avit_batch_error', message: 'Second run failed' },
    ...opening,
    { type: 'avit_item', avit: AVITS[2], tool: 'grep' },
  ]),
};

const SEEDS = Array.from({ length: 140 }, (_, index) => index + 1);
const cases = () => [
  ...Object.entries(NAMED),
  ...SEEDS.map(seed => [
    `generated seed ${seed} (${ENDINGS[seed % ENDINGS.length]})`,
    sequence(seed),
  ]),
];

describe('Feature: replay and restore leave the run view exactly as live events do', () => {
  it(
    'Scenario: Given generated and named event sequences, when the server log is replayed in a ' +
      'fresh page, then the DOM and the log scroll equal live application of the same events',
    () => {
      for (const [name, events] of cases()) {
        const expected = picture(live(events));
        const f = client();
        assert.equal(f.run.replay(copy(events)), true, name);
        assert.deepEqual(picture(f), expected, name);
      }
    },
  );

  it(
    'Scenario: Given the copy a live page stored, when a fresh page restores it, then the DOM ' +
      'and the log scroll equal live application of the stored events',
    () => {
      for (const [name, events] of cases()) {
        const source = live(events);
        const stored = JSON.parse(source.entries.get(STORE_KEY));
        const f = client(new Map(source.entries));
        assert.equal(f.run.restore(), true, name);
        assert.deepEqual(picture(f), picture(live(stored)), name);
      }
    },
  );

  it(
    'Scenario: Given a page that already shows a run, when the server log is replayed into it, ' +
      'then the DOM equals a fresh page that replayed the same log',
    () => {
      for (const seed of SEEDS.slice(0, 30)) {
        const f = live(sequence(seed + 1000));
        f.log.scrollTop = 0;
        f.run.replay(copy(sequence(seed)));
        assert.deepEqual(picture(f).dom, picture(live(sequence(seed))).dom, `seed ${seed}`);
        assert.equal(f.log.scrollTop, picture(live(sequence(seed))).scrollTop, `seed ${seed}`);
      }
    },
  );

  it(
    'Scenario: Given a running log over forty events long, when the replay completes, then the ' +
      'log is open and scrolled to its last entry',
    () => {
      const events = stamp([...opening, ...many(60)]);
      const f = client();
      f.run.replay(copy(events));
      assert.equal(f.root.querySelector('.fp-run-log').open, true);
      assert.ok(f.lowest() > 0, 'the log is taller than its box');
      assert.equal(f.log.scrollTop, f.lowest(), 'the log ends at its last entry');
    },
  );
});

describe('Feature: a replay or restore that meets a malformed event', () => {
  const expanding = stamp(opening.slice(0, 2));
  const running = stamp([
    ...opening,
    { type: 'avit_item', avit: AVITS[0], stage: 'triage' },
    { type: 'avit_item', avit: AVITS[1], stage: 'done', done: true, result: 'noted' },
  ]);
  // Each malformed event changes the run before it throws, so a summary taken after it differs
  // from the summary of the good events before it.
  const CASES = {
    'a batch start without AVITs while tasks expand': {
      before: expanding,
      event: { type: 'avit_batch_start', at: at(5) },
    },
    'a batch start with two more AVITs and a limit without its skipped list': {
      before: running,
      event: {
        type: 'avit_batch_start',
        at: at(5),
        avits: [...AVITS, 'AVIT0000004', 'AVIT0000005'],
        truncated: {},
      },
    },
  };
  const summary = f => ({
    counts: f.node('fpreview-counts').textContent,
    status: f.node('fpreview-run-status').textContent,
    note: f.node('fpreview-run-note').textContent,
    tasks: f.node('fpreview-task-counts').textContent,
    progress: f.node('fpreview-progress').getAttribute('aria-valuetext'),
    hidden: f.node('fpreview-run').classList.contains('hidden'),
  });
  // The event's own error, thrown while it is applied: the summary's walk over the same malformed
  // value would throw the same message, so the frame tells the two apart. The error comes from the
  // page's realm, so it is no instance of this realm's TypeError.
  const thrownBy =
    (name, message = "Cannot read properties of undefined (reading 'length')") =>
    error => {
      assert.equal(error.name, 'TypeError');
      assert.equal(error.message, message);
      const frame = error.stack.split('\n').find(line => /at (apply|summarize) /.test(line));
      assert.match(frame, new RegExp(`at ${name} `));
      return true;
    };
  const later = f => () =>
    f.run.handle({ type: 'avit_item', avit: AVITS[2], stage: 'triage', at: at(9) });
  const storedAgain = f => assert.equal(JSON.parse(f.entries.get(STORE_KEY)).at(-1).avit, AVITS[2]);

  it(
    'Scenario: Given a batch start without AVITs while tasks expand, when it is replayed, then ' +
      'its TypeError propagates, the summary still shows the expansion, and events are stored again',
    () => {
      const { before, event } = CASES['a batch start without AVITs while tasks expand'];
      const f = client();
      assert.throws(() => f.run.replay(copy([...before, event])), thrownBy('apply'));
      assert.deepEqual(summary(f), summary(live(before)));
      assert.equal(summary(f).status, 'Expanding SCTASKs and ISSTs');
      later(f)();
      storedAgain(f);
    },
  );

  it(
    'Scenario: Given a batch start with two more AVITs and a limit without its skipped list, ' +
      'when it is replayed, then its TypeError propagates, the summary still counts three AVITs, ' +
      'and every later summary meets the malformed limit',
    () => {
      const { before, event } =
        CASES['a batch start with two more AVITs and a limit without its skipped list'];
      const f = client();
      assert.throws(() => f.run.replay(copy([...before, event])), thrownBy('apply'));
      assert.deepEqual(summary(f), summary(live(before)));
      assert.match(summary(f).counts, /^1 \/ 3 · 1 active · 1 queued/);
      assert.throws(later(f), thrownBy('summarize'));
      storedAgain(f);
    },
  );

  it(
    'Scenario: Given a stored copy whose last event is malformed, when the page restores it, ' +
      'then the TypeError propagates, the summary shows the good events, and events are stored again',
    () => {
      const { before, event } = CASES['a batch start without AVITs while tasks expand'];
      const f = client(new Map([[STORE_KEY, JSON.stringify([...before, event])]]));
      assert.throws(() => f.run.restore(), thrownBy('apply'));
      assert.deepEqual(summary(f), summary(live(before)));
      later(f)();
      storedAgain(f);
    },
  );

  /** Live application stopped by the first event that throws, as a page that received the events one by one. */
  const liveUntilThrow = (events, f = client()) => {
    for (const event of copy(events)) {
      try {
        f.run.handle(event);
      } catch (error) {
        return { f, error };
      }
    }
    return { f, error: null };
  };
  const sameError = expected => error => {
    assert.ok(expected, 'live application throws too');
    assert.equal(error.name, expected.name);
    assert.equal(error.message, expected.message);
    return true;
  };
  // reset() hides the section, then the missing list throws before any summary shows it again.
  const runStartWithoutAvits = { type: 'fp_run_start', at: at(7), sctasks: [] };
  const STOPPED = {
    ...Object.fromEntries(
      Object.entries(CASES).map(([name, { before, event }]) => [name, [...before, event]]),
    ),
    'a run start without its AVIT list': [runStartWithoutAvits],
    'a run start without its AVIT list after a running run': [...running, runStartWithoutAvits],
  };

  it(
    'Scenario: Given each malformed log, when it is replayed or restored in a fresh page, then ' +
      'the same error propagates and the DOM and log scroll equal live application stopped by it',
    () => {
      for (const [name, events] of Object.entries(STOPPED)) {
        const expected = liveUntilThrow(events);
        const replayed = client();
        assert.throws(() => replayed.run.replay(copy(events)), sameError(expected.error), name);
        assert.deepEqual(picture(replayed), picture(expected.f), name);
        const restored = client(new Map([[STORE_KEY, JSON.stringify(events)]]));
        assert.throws(() => restored.run.restore(), sameError(expected.error), name);
        assert.deepEqual(picture(restored), picture(expected.f), name);
      }
    },
  );

  it(
    'Scenario: Given a page showing a running run, when a log whose run start has no AVIT list ' +
      'is replayed into it, then its TypeError propagates and the section is hidden as live leaves it',
    () => {
      const expected = liveUntilThrow([runStartWithoutAvits], live(running));
      assert.equal(summary(expected.f).hidden, true);
      const f = live(running);
      assert.throws(() => f.run.replay(copy([runStartWithoutAvits])), thrownBy('apply'));
      assert.equal(summary(f).hidden, true);
      assert.deepEqual(picture(f).dom, picture(expected.f).dom);
    },
  );

  // A task numbered null is applied without error, and only the summary, which reads every
  // task number as text, fails on it.
  const nullTask = { type: 'sctask_item', sctask: null, stage: 'reviewing', at: at(2) };
  const summaryError = thrownBy(
    'summarize',
    "Cannot read properties of null (reading 'startsWith')",
  );

  it(
    'Scenario: Given a task numbered null early in a long log, when it is replayed, then the ' +
      "summary's TypeError stops the log at that event, and no later event or trim is applied",
    () => {
      // An AVIT event, then enough cheap log lines to pass the log's 3,000-entry trim.
      const tail = [
        { type: 'avit_item', avit: AVITS[0], stage: 'triage', at: at(3) },
        ...Array.from({ length: 3002 }, (_, index) => ({
          type: 'avit_batch_error',
          message: `failure ${index}`,
          at: at(4 + index),
        })),
      ];
      const f = client();
      assert.throws(() => f.run.replay(copy([opening[0], nullTask, ...tail])), summaryError);
      assert.equal(
        f.root.querySelector('.fp-run-log summary').textContent,
        'Activity log · 2 events',
      );
      assert.equal(f.log.dataset.trimmed, undefined);
      assert.equal(f.root.querySelector(`#avit-${AVITS[0]}`), null, 'no AVIT card was made');
      assert.equal(f.node('fpreview-run-status').textContent, 'Expanding SCTASKs and ISSTs');
    },
  );

  it(
    'Scenario: Given a log that was trimmed before, when a log stopped by a task numbered null ' +
      'replaces it, then the trimmed mark stays as it was',
    () => {
      const f = client();
      f.log.dataset.trimmed = '1';
      assert.throws(() => f.run.replay(copy([opening[0], nullTask])), summaryError);
      assert.equal(f.log.dataset.trimmed, '1');
      assert.equal(
        f.root.querySelector('.fp-run-log summary').textContent,
        'Activity log · 2 events (oldest hidden)',
      );
    },
  );

  // A later run start resets the run and drops the task numbered null, so a replay that summarised
  // only at its end would never meet it, where live application stops at the null task.
  const secondRun = [
    { type: 'fp_run_start', avits: [AVITS[0]], sctasks: [] },
    { type: 'avit_item', avit: AVITS[0], stage: 'triage' },
  ];
  const RESET_AFTER_NULL = {
    'a task numbered null, then a second run start': stamp([opening[0], nullTask, ...secondRun]),
    'a task numbered null in a second run, then a third run start': stamp([
      ...opening,
      ...many(5),
      { type: 'fp_run_start', avits: [], sctasks: [TASK] },
      nullTask,
      { type: 'avit_item', avit: AVITS[1], stage: 'triage' },
      ...secondRun,
    ]),
    'a task numbered null after a completed run over forty events, then a second run start': stamp([
      ...opening,
      ...many(45),
      { type: 'avit_batch_complete' },
      { type: 'fp_run_start', avits: [], sctasks: [TASK] },
      nullTask,
      ...secondRun,
    ]),
  };

  it(
    'Scenario: Given a task numbered null and a later run start, when the log is replayed or ' +
      "restored, then the summary's TypeError stops it at the null task as live application " +
      'does, with the same DOM and log scroll, and the later run is not shown',
    { todo: 'until a replay summarises before each later run start' },
    () => {
      for (const [name, events] of Object.entries(RESET_AFTER_NULL)) {
        const expected = liveUntilThrow(events);
        assert.ok(expected.error, name);
        summaryError(expected.error);
        const replayed = client();
        assert.throws(() => replayed.run.replay(copy(events)), summaryError, name);
        assert.deepEqual(picture(replayed), picture(expected.f), name);
        assert.equal(replayed.root.querySelector(`#avit-${AVITS[0]}`) === null, true, name);
        const restored = client(new Map([[STORE_KEY, JSON.stringify(events)]]));
        assert.throws(() => restored.run.restore(), summaryError, name);
        assert.deepEqual(picture(restored), picture(expected.f), name);
      }
    },
  );
});
