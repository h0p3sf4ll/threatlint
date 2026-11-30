'use strict';
const { describe, it, test } = require('node:test');
const assert = require('node:assert/strict');
const { createActivityLog } = require('../public/activity-log.js');
const { createDocument } = require('./helpers/dom.cjs');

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
