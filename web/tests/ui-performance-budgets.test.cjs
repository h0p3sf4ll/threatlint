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
const { FakeElement, createDocument } = require('./helpers/dom.cjs');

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
    { todo: 'the activity log reads its entry three times per chunk until it tracks the size' },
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
    { todo: 'the activity log reads its entry three times per chunk until it tracks the size' },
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
