'use strict';

/**
 * A plain JSON picture of a fake-DOM subtree (web/tests/helpers/dom.cjs), for comparing two
 * renderings byte for byte: what a script left on the page after a call, not how it got there.
 *
 * Each element gives its tag, id, class, sorted attributes, data attributes and style properties,
 * the hidden, disabled, checked and open flags, a form control's value, sanitised markup written
 * through innerHTML, a scroll position other than zero, any other plain value a script set on it
 * (dateTime, for one), and its child nodes in order. A Text node is { text } on its own, so two
 * Text nodes "a" and "b" differ from one Text node "ab", as they do in a browser. Listeners and
 * anything a browser would lay out are not part of it.
 */

const { FakeText } = require('./dom.cjs');

const sorted = entries => Object.fromEntries([...entries].sort(([a], [b]) => (a < b ? -1 : 1)));
const FORM_TAGS = ['INPUT', 'SELECT', 'TEXTAREA'];
// What every fake element carries for itself, or what the picture already shows another way.
const OWN = new Set([
  'tagName',
  'localName',
  'ownerDocument',
  'allowInnerHTML',
  'parentNode',
  'childNodes',
  'attributes',
  'dataset',
  'style',
  'className',
  'classList',
  'scrollTop',
  'scrollHeight',
  'clientHeight',
  'open',
]);

function snapshot(node) {
  if (node instanceof FakeText) return { text: node.data };
  const picture = { tag: node.localName };
  if (node.id) picture.id = node.id;
  if (node.className) picture.className = node.className;
  const attributes = [...node.attributes].filter(([name]) => name !== 'id');
  if (attributes.length) picture.attributes = sorted(attributes);
  if (Object.keys(node.dataset).length) picture.dataset = sorted(Object.entries(node.dataset));
  const style = Object.entries(node.style).filter(([, value]) => value !== undefined);
  if (style.length) picture.style = sorted(style.map(([name, value]) => [name, String(value)]));
  for (const flag of ['hidden', 'disabled', 'checked']) if (node[flag]) picture[flag] = true;
  if (node.open !== undefined) picture.open = Boolean(node.open);
  if (FORM_TAGS.includes(node.tagName)) picture.value = node.value;
  if (node.innerHTML) picture.innerHTML = node.innerHTML;
  if (node.scrollTop) picture.scrollTop = node.scrollTop;
  const properties = Object.entries(node).filter(
    ([name, value]) =>
      !OWN.has(name) && value != null && typeof value !== 'object' && typeof value !== 'function',
  );
  if (properties.length) picture.properties = sorted(properties);
  if (node.childNodes.length) picture.children = node.childNodes.map(snapshot);
  return picture;
}

module.exports = { snapshot };
