'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createDocument } = require('./helpers/dom.cjs');
const { snapshot } = require('./helpers/dom-snapshot.cjs');

// One small rendering with every part the picture records; `change` alters exactly one of them.
function rendering(change = () => {}) {
  const document = createDocument({ allowInnerHTML: true });
  const root = document.createElement('section');
  root.id = 'fixture-root';
  root.className = 'fixture hidden';
  root.setAttribute('aria-live', 'polite');
  root.dataset.agentId = 'triage';
  const bar = document.createElement('span');
  bar.style.width = '50%';
  const time = document.createElement('time');
  time.dateTime = '2026-01-01T00:00:00.000Z';
  const details = document.createElement('details');
  details.open = true;
  const input = document.createElement('input');
  input.value = 'typed';
  input.disabled = true;
  const text = document.createElement('div');
  text.append(document.createTextNode('first '), document.createTextNode('second'));
  const markup = document.createElement('div');
  markup.innerHTML = '<p>sanitised</p>';
  const log = document.createElement('ol');
  log.scrollTop = 40;
  root.append(bar, time, details, input, text, markup, log);
  change({ document, root, bar, time, details, input, text, markup, log });
  return root;
}

describe('Feature: a fake-DOM snapshot compares two renderings exactly', () => {
  it('Scenario: Given two identical renderings, when each is pictured, then the pictures are equal', () => {
    assert.deepEqual(snapshot(rendering()), snapshot(rendering()));
    assert.equal(JSON.stringify(snapshot(rendering())), JSON.stringify(snapshot(rendering())));
  });

  it('Scenario: Given a rendering, when it is pictured, then the picture is plain JSON data', () => {
    const picture = snapshot(rendering());
    assert.deepEqual(JSON.parse(JSON.stringify(picture)), picture);
    assert.deepEqual(picture.children[4], {
      tag: 'div',
      children: [{ text: 'first ' }, { text: 'second' }],
    });
    assert.deepEqual(picture.children[1], {
      tag: 'time',
      properties: { dateTime: '2026-01-01T00:00:00.000Z' },
    });
  });

  const mutations = {
    'a class': ({ root }) => root.classList.remove('hidden'),
    'a data attribute': ({ root }) => (root.dataset.agentId = 'review'),
    'an attribute': ({ root }) => root.setAttribute('aria-live', 'off'),
    'a style width': ({ bar }) => (bar.style.width = '60%'),
    'a property such as dateTime': ({ time }) => (time.dateTime = '2026-01-01T00:00:01.000Z'),
    'the open flag': ({ details }) => (details.open = false),
    'a disabled flag': ({ input }) => (input.disabled = false),
    'a value': ({ input }) => (input.value = 'other'),
    'one Text node in place of two': ({ document, text }) =>
      text.replaceChildren(document.createTextNode('first second')),
    'the text': ({ text }) => text.lastChild.remove(),
    'sanitised markup': ({ markup }) => (markup.innerHTML = '<p>other</p>'),
    'a scroll position': ({ log }) => (log.scrollTop = 0),
    'the order of children': ({ root, bar }) => root.append(bar),
    'an id': ({ bar }) => (bar.id = 'fixture-bar'),
  };
  for (const [part, change] of Object.entries(mutations)) {
    it(`Scenario: Given two renderings that differ only in ${part}, when each is pictured, then the pictures differ`, () => {
      assert.notDeepEqual(snapshot(rendering(change)), snapshot(rendering()));
    });
  }
});
