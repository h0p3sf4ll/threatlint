'use strict';

/**
 * Operation budgets the front end promises, counted in the fake DOM (web/tests/helpers/dom.cjs).
 *
 * The fake DOM lays nothing out and measures no time: these scenarios count the work a script
 * asks of the DOM (text serialised, summaries rebuilt, layout values read), which is what grows
 * with a long run. They say nothing about how many milliseconds a browser spends.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createActivityLog } = require('../public/activity-log.js');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  descendants,
  loadWithKernel,
} = require('./helpers/dom.cjs');

/** Runs `action` and counts the textContent reads it made of elements, and the characters. */
function countTextReads(action) {
  const descriptor = Object.getOwnPropertyDescriptor(FakeElement.prototype, 'textContent');
  const counted = { reads: 0, characters: 0 };
  let depth = 0;
  Object.defineProperty(FakeElement.prototype, 'textContent', {
    ...descriptor,
    get() {
      depth++;
      try {
        const text = descriptor.get.call(this);
        // An element's text joins its children's; only the outermost read is the script's.
        if (depth === 1) {
          counted.reads++;
          counted.characters += text.length;
        }
        return text;
      } finally {
        depth--;
      }
    },
  });
  try {
    action();
  } finally {
    Object.defineProperty(FakeElement.prototype, 'textContent', descriptor);
  }
  return counted;
}

describe('Feature: the activity log reads its streaming entry back only to truncate it', () => {
  const CAP = 100_000;
  const KEPT = 80_000;
  const LABEL = 'Agent a\n';
  const MARKER = '[Earlier output omitted]\n';
  // After a truncation the entry holds LABEL + MARKER + KEPT characters, so the next one needs at
  // least GAP more: a stream of N characters truncates at most ceil(N / GAP) times, and each
  // truncation reads the entry once, at most CAP plus one chunk long.
  const GAP = CAP - KEPT - LABEL.length - MARKER.length;
  const budget = (appended, chunk) => {
    const truncations = Math.ceil(appended / GAP);
    return { reads: 1 + truncations, characters: LABEL.length + truncations * (CAP + chunk) };
  };

  function stream(chunks, size) {
    const document = createDocument();
    const container = document.createElement('div');
    const log = createActivityLog(container, { document, labelFor: id => `Agent ${id}` });
    const chunk = 'x'.repeat(size);
    return countTextReads(() => {
      for (let index = 0; index < chunks; index++) log.text(chunk, 'a');
    });
  }

  it(
    'Scenario: Given one agent and four thousand chunks of twenty characters, when they are ' +
      'appended, then the text read stays within the budget the two limits give',
    () => {
      const limit = budget(80_000, 20);
      const counted = stream(4_000, 20);
      assert.ok(counted.reads <= limit.reads, `${counted.reads} reads, limit ${limit.reads}`);
      assert.ok(
        counted.characters <= limit.characters,
        `${counted.characters} characters read, limit ${limit.characters}`,
      );
    },
  );

  it(
    'Scenario: Given one agent and twelve thousand chunks of twenty characters crossing the ' +
      'cap many times, when they are appended, then the text read stays within the budget',
    () => {
      const limit = budget(240_000, 20);
      const counted = stream(12_000, 20);
      assert.ok(counted.reads <= limit.reads, `${counted.reads} reads, limit ${limit.reads}`);
      assert.ok(
        counted.characters <= limit.characters,
        `${counted.characters} characters read, limit ${limit.characters}`,
      );
    },
  );
});

describe('Feature: a finding-triage replay summarises the run and follows its log once', () => {
  const TODO = 'replay summarises and reads the log height after every event until it defers them';

  // A page with the run view, counting summaries (each rebuilds #fpreview-counts) and the log
  // height reads a browser answers with a layout.
  function page(entries = new Map()) {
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
    const counted = { summaries: 0, heightReads: 0 };
    const counts = mounted('fpreview-counts');
    const rebuild = counts.replaceChildren.bind(counts);
    counts.replaceChildren = (...nodes) => {
      counted.summaries++;
      rebuild(...nodes);
    };
    const log = mounted('fpreview-run-log');
    Object.defineProperty(log, 'scrollHeight', {
      get: () => {
        counted.heightReads++;
        return log.childElementCount * 20;
      },
    });
    return { run, counted };
  }

  // 500 events: a start, three tasks, a batch of 40 AVITs, their stages and tool calls, results.
  function log500({ complete }) {
    const avits = Array.from({ length: 40 }, (_, i) => `AVIT${String(i + 1).padStart(7, '0')}`);
    const tasks = ['SCTASK0000001', 'SCTASK0000002', 'SCTASK0000003'];
    const events = [{ type: 'fp_run_start', avits: [], sctasks: tasks }];
    tasks.forEach((sctask, index) =>
      events.push({
        type: 'sctask_item',
        sctask,
        stage: 'reviewing',
        avits: avits.filter((_, i) => i % 3 === index),
      }),
    );
    events.push({ type: 'avit_batch_start', avits, sctasks: tasks });
    const rounds = [
      { stage: 'fetching' },
      { stage: 'checkout' },
      { stage: 'triage' },
      ...Array.from({ length: 6 }, (_, i) => ({ tool: i % 2 ? 'read_file' : 'grep' })),
      { stage: 'reported', disposition: 'FALSE POSITIVE' },
      { stage: 'done', done: true, result: 'noted' },
    ];
    for (let index = 0; events.length < 499; index++) {
      const round = rounds[Math.floor(index / avits.length)] || { tool: 'grep' };
      events.push({ type: 'avit_item', avit: avits[index % avits.length], ...round });
    }
    if (complete) events.push({ type: 'avit_batch_complete' });
    else events.push({ type: 'avit_item', avit: avits[0], tool: 'grep' });
    return events.map((event, index) => ({
      ...event,
      at: new Date(Date.UTC(2026, 0, 1, 0, 0, index)).toISOString(),
    }));
  }

  for (const complete of [false, true]) {
    const ending = complete ? 'a completed run' : 'a run still in progress';
    it(
      `Scenario: Given the server's 500-event log of ${ending}, when it is replayed, then the ` +
        'summary is rebuilt once and the log height is read at most once',
      { todo: TODO },
      () => {
        const f = page();
        f.run.replay(log500({ complete }));
        assert.equal(f.counted.summaries, 1);
        assert.ok(f.counted.heightReads <= 1, `${f.counted.heightReads} log height reads`);
      },
    );
  }

  it(
    "Scenario: Given this session's stored 500-event log, when the page restores it, then the " +
      'summary is rebuilt once and the log height is read at most once',
    { todo: TODO },
    () => {
      const entries = new Map([
        ['threatlint.fpreview.run.v1', JSON.stringify(log500({ complete: true }))],
      ]);
      const f = page(entries);
      assert.equal(f.run.restore(), true);
      assert.equal(f.counted.summaries, 1);
      assert.ok(f.counted.heightReads <= 1, `${f.counted.heightReads} log height reads`);
    },
  );

  it('Scenario: Given live events, when each arrives, then each is summarised as it comes', () => {
    const f = page();
    const events = log500({ complete: true }).slice(0, 50);
    for (const event of events) f.run.handle(event);
    assert.equal(f.counted.summaries, 50);
  });
});
