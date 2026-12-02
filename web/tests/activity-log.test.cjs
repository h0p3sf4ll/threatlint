'use strict';
const { describe, it, test } = require('node:test');
const assert = require('node:assert/strict');
const { createActivityLog } = require('../public/activity-log.js');
const crypto = require('node:crypto');
const { createDocument } = require('./helpers/dom.cjs');
const { snapshot } = require('./helpers/dom-snapshot.cjs');

// Recorded on the activity log before it tracked the streaming entry's size (sha256 of the
// snapshot JSON): the scenarios below must keep producing exactly these DOMs.
const LONG_SEQUENCE_DIGEST = 'cb0d2ed16cc9cdae9ae590254f4c69ebf296184d71fc9d75b63b52eb57d4b686';
const STEADY_STREAM_DIGEST = 'a1950cd735ea11ac2910c6374b62618ef458b05df3c83cf8633c48dfd3d13e83';

function fixture() {
  const document = createDocument();
  const container = document.createElement('div');
  const log = createActivityLog(container, { document, labelFor: id => `Agent ${id}` });
  return { container, log };
}

test('six thousand alternating agent chunks keep recent labels within the shared DOM budget', () => {
  const { container, log } = fixture();
  for (let index = 0; index < 6000; index++) log.text(`fixture ${index}`, String(index % 2));
  assert.equal(container.childElementCount, 500);
  assert.match(container.lastElementChild.textContent, /Agent 1\nfixture 5999/);
  assert.match(container.firstElementChild.textContent, /Agent 0/);
  assert.ok(container.textContent.length <= 200_000);
  log.event('complete');
  assert.equal(container.childElementCount, 500);
});

test('large streaming messages obey a total character budget and clear resets accounting', () => {
  const { container, log } = fixture();
  for (let index = 0; index < 30; index++) log.text('x'.repeat(100000), String(index % 2));
  assert.ok(container.textContent.length <= 200_000);
  log.clear();
  assert.equal(container.childElementCount, 0);
  log.text('new run', 'fresh');
  assert.equal(container.childElementCount, 1);
  assert.equal(container.textContent, 'Agent fresh\nnew run');
});

describe('Feature: the activity log renders exactly the same entries, text and Text nodes', () => {
  const digest = node =>
    crypto
      .createHash('sha256')
      .update(JSON.stringify(snapshot(node)))
      .digest('hex');
  const letter = index => String.fromCharCode(97 + (index % 26));

  function labelled() {
    const document = createDocument();
    const container = document.createElement('div');
    const labels = new Map();
    const log = createActivityLog(container, {
      document,
      labelFor: id => labels.get(id) || `Agent ${id}`,
    });
    return { container, log, labels };
  }

  it(
    'Scenario: Given events, chunks from two agents, an empty chunk and a renamed agent, ' +
      'when they are logged, then each entry has its class, agent and Text nodes as today',
    () => {
      const { container, log, labels } = labelled();
      log.event('<b>started</b>', 'info');
      log.text('one', 'a');
      log.text(' two', 'a');
      log.text('', 'a');
      log.text('other', 'b');
      labels.set('a', 'Renamed');
      log.text('three', 'a');
      log.text(' four', 'a');
      log.event(42);
      log.text('plain');
      assert.deepEqual(snapshot(container), {
        tag: 'div',
        children: [
          { tag: 'div', className: 'log-event info', children: [{ text: '<b>started</b>' }] },
          {
            tag: 'div',
            className: 'log-text',
            dataset: { agentId: 'a' },
            children: [{ text: 'Agent a\n' }, { text: 'one' }, { text: ' two' }, { text: '' }],
          },
          {
            tag: 'div',
            className: 'log-text',
            dataset: { agentId: 'b' },
            children: [{ text: 'Agent b\n' }, { text: 'other' }],
          },
          {
            tag: 'div',
            className: 'log-text',
            dataset: { agentId: 'a' },
            children: [{ text: 'Renamed\n' }, { text: 'three' }, { text: ' four' }],
          },
          { tag: 'div', className: 'log-event ', children: [{ text: '42' }] },
          {
            tag: 'div',
            className: 'log-text',
            dataset: { agentId: '' },
            children: [{ text: 'plain' }],
          },
        ],
      });
    },
  );

  it(
    'Scenario: Given one stream past one hundred thousand characters, when the next chunk ' +
      'arrives, then the entry is one Text node with the marker and the newest eighty thousand',
    () => {
      const { container, log } = labelled();
      for (let index = 0; index < 6; index++) log.text(letter(index).repeat(19_000), 'a');
      const entry = container.lastElementChild;
      assert.equal(entry.childNodes.length, 1);
      const text = entry.textContent;
      assert.equal(text.length, 'Agent a\n[Earlier output omitted]\n'.length + 80_000);
      assert.ok(text.startsWith('Agent a\n[Earlier output omitted]\n'));
      const appended = Array.from({ length: 6 }, (_, index) => letter(index).repeat(19_000));
      assert.equal(text.slice(-80_000), appended.join('').slice(-80_000));
      log.text('next', 'a');
      assert.deepEqual(
        entry.childNodes.map(node => node.data.length),
        [text.length, 4],
        'a later chunk is its own Text node again',
      );
    },
  );

  it(
    'Scenario: Given one chunk longer than eighty thousand characters, when it is logged, ' +
      'then only its newest eighty thousand are kept, without the marker',
    () => {
      const { container, log } = labelled();
      log.text(`${'o'.repeat(20_000)}${'n'.repeat(80_000)}`, 'a');
      assert.deepEqual(
        container.lastElementChild.childNodes.map(node => node.data),
        ['Agent a\n', 'n'.repeat(80_000)],
      );
    },
  );

  it(
    'Scenario: Given a character budget of thirty, when chunks bring the total past it, ' +
      'then the oldest entry leaves at exactly the first character over',
    () => {
      const document = createDocument();
      const container = document.createElement('div');
      const log = createActivityLog(container, { document, maxCharacters: 30 });
      log.event('0123456789');
      for (let index = 0; index < 18; index++) log.text('x', 'a');
      assert.equal(container.childElementCount, 2, "10 + 'a\\n' + 18 = 30 keeps the event");
      log.text('x', 'a');
      assert.equal(container.childElementCount, 1, '31 characters evict it');
      assert.equal(container.textContent, `a\n${'x'.repeat(19)}`);
    },
  );

  it(
    'Scenario: Given a stream at exactly one hundred thousand characters, before and after a ' +
      'truncation, when one more character arrives, then only that character truncates it',
    () => {
      const { container, log } = labelled();
      const entry = () => container.lastElementChild;
      log.text('x'.repeat(50_000), 'a');
      log.text('x'.repeat(50_000 - 'Agent a\n'.length), 'a');
      assert.equal(entry().textContent.length, 100_000);
      assert.equal(entry().childNodes.length, 3, 'exactly the cap is not truncated');
      log.text('y', 'a');
      const truncated = 'Agent a\n[Earlier output omitted]\n'.length + 80_000;
      assert.equal(entry().textContent.length, truncated);
      assert.equal(entry().childNodes.length, 1);
      log.text('z'.repeat(100_000 - truncated), 'a');
      assert.equal(entry().textContent.length, 100_000);
      assert.equal(entry().childNodes.length, 2, 'the cap is not reached early after one');
      log.text('w', 'a');
      assert.equal(entry().childNodes.length, 1);
      assert.ok(entry().textContent.endsWith('zw'));
    },
  );

  it(
    'Scenario: Given a long mixed sequence that truncates streams three times, renames an ' +
      'agent and trims by count and by characters, when it is logged, then the DOM is as today',
    () => {
      const { container, log, labels } = labelled();
      for (let index = 0; index < 12; index++) log.text(letter(index).repeat(19_000), 'a');
      log.event('switch', 'info');
      for (let index = 0; index < 8; index++) {
        if (index === 4) labels.set('b', 'Renamed');
        log.text(letter(index + 3).repeat(15_000), 'b');
      }
      log.text('', 'b');
      for (let index = 0; index < 600; index++)
        log.event(`event ${index}`, index % 7 ? '' : 'warn');
      assert.equal(container.childElementCount, 500);
      for (let index = 0; index < 6; index++)
        log.text(letter(index + 9).repeat(60_000), index % 2 ? 'c' : 'd');
      log.text('tail', 'd');
      assert.ok(container.textContent.length <= 200_000);
      assert.equal(container.childElementCount, 4);
      assert.equal(digest(container), LONG_SEQUENCE_DIGEST);
    },
  );

  it(
    'Scenario: Given one agent streaming twenty-character chunks across the cap many times, ' +
      'when they are logged, then the entry and its Text nodes are as today',
    () => {
      const { container, log } = labelled();
      for (let index = 0; index < 12_000; index++)
        log.text(`${letter(index)}${String(index).padStart(19, '.')}`, 'a');
      assert.equal(container.childElementCount, 1);
      assert.ok(container.textContent.length <= 100_000);
      assert.equal(digest(container), STEADY_STREAM_DIGEST);
    },
  );
});

describe('Feature: the activity log follows output while the reader is at the bottom', () => {
  const ROW = 20;
  const HEIGHT = 200;

  // Nothing is laid out in the fake DOM, so this viewport reports the height its entries would
  // have and, like a browser, never scrolls past the last one.
  function viewport(entries) {
    const { container, log } = fixture();
    let top = 0;
    const lowest = () => Math.max(0, container.scrollHeight - HEIGHT);
    Object.defineProperties(container, {
      scrollHeight: { get: () => container.childElementCount * ROW },
      scrollTop: {
        get: () => top,
        set: value => {
          top = Math.max(0, Math.min(value, lowest()));
        },
      },
    });
    container.clientHeight = HEIGHT;
    for (let index = 0; index < entries; index++) log.event(`entry ${index}`);
    return { container, log, lowest };
  }

  it(
    'Scenario: Given a reader at the bottom, when events and chunks arrive, ' +
      'then the newest entry stays in view',
    () => {
      const { container, log, lowest } = viewport(0);
      for (let index = 0; index < 30; index++) {
        if (index % 2) log.event(`event ${index}`);
        else log.text(`chunk ${index}`, `agent-${index}`);
        assert.equal(container.scrollTop, lowest(), `after entry ${index}`);
      }
      assert.equal(container.scrollTop, 30 * ROW - HEIGHT, 'the viewport really scrolled');
    },
  );

  it(
    'Scenario: Given a reader who scrolled up, when events and chunks arrive, ' +
      'then the view does not move',
    () => {
      const { container, log, lowest } = viewport(30);
      container.scrollTop = 100;
      log.event('complete');
      log.text('late chunk', 'triage');
      assert.equal(container.childElementCount, 32);
      assert.equal(container.scrollTop, 100);
      container.scrollTop = lowest();
      log.text('next chunk', 'review');
      assert.equal(container.scrollTop, lowest(), 'scrolling back down resumes following');
    },
  );

  it(
    'Scenario: Given a reader a few lines above the bottom, when output arrives, ' +
      'then the view follows only within one hundred pixels',
    () => {
      const { container, log, lowest } = viewport(30);
      container.scrollTop = lowest() - 99;
      log.event('near enough');
      assert.equal(container.scrollTop, lowest());
      const away = lowest() - 100;
      container.scrollTop = away;
      log.text('too far', 'triage');
      assert.equal(container.scrollTop, away);
    },
  );
});
