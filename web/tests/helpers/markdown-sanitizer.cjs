'use strict';

/**
 * The Markdown pipeline of the page, for the fake DOM: the vendored marked itself, and a stand-in
 * for DOMPurify's attribute rules, so a test can say which attribute of an untrusted fragment
 * reaches the DOM through the kernel's two entry points.
 *
 * - realMarked(): the file /vendor/marked.js serves (render-proof/site.cjs VENDOR), run as the page
 *   runs it, a classic script that sets marked on its global object.
 * - purifyAllowlists(): the html profile's tag and attribute allowlists, and the elements whose
 *   content goes with them when they are removed (FORBID_CONTENTS), read from the DOMPurify file
 *   the page loads (/vendor/purify.js).
 * - purifyStandIn(): sanitize(html, config) with DOMPurify's attribute rules, in DOMPurify's order:
 *   the value is trimmed, SANITIZE_NAMED_PROPS prefixes an id or a name with user-content-, then
 *   FORBID_ATTR, then for on any element but label and output (DOMPurify's patch-linkage rule),
 *   then SANITIZE_DOM removes an id or a name whose value is a property of document or of a form
 *   element (CLOBBERING_NAMES holds the ones the tests use), then the attribute allowlist (the
 *   profile's, or ALLOWED_ATTR), with data-* unless ALLOW_DATA_ATTR is false and aria-* unless
 *   ALLOW_ARIA_ATTR is false. The tag allowlist is the html profile's (USE_PROFILES) or
 *   ALLOWED_TAGS, never both. A tag outside the allowlist or in FORBID_TAGS is removed and its
 *   content kept, as
 *   DOMPurify's KEEP_CONTENT does, except the elements of its FORBID_CONTENTS default (audio,
 *   video, template, svg, math and the others it lists), whose content DOMPurify drops with them.
 *   URL values are not judged here:
 *   the kernel's link pass and the hostile-URL table cover them, and the rendering proof runs the
 *   real DOMPurify in Chromium.
 * - parseMarkup(html) and toFake(document, nodes): the small markup reader both use, for the
 *   markup marked writes (elements, attributes in quotes or bare, text, comments, void elements).
 */

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const NODE_MODULES = path.join(__dirname, '..', '..', 'node_modules');
const NAMED_PROPS_PREFIX = 'user-content-';

/** Properties of document or of a form element in every browser: SANITIZE_DOM removes them. */
const CLOBBERING_NAMES = Object.freeze(['cookie', 'domain', 'forms', 'action', 'submit', 'method']);

const VOID = new Set(['area', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'wbr']);

function realMarked() {
  const file = path.join(NODE_MODULES, 'marked', 'lib', 'marked.umd.js');
  const page = {};
  vm.runInNewContext(fs.readFileSync(file, 'utf8'), page, { filename: file });
  return page.marked;
}

let allowlists;

/** The html profile's tag and attribute allowlists, read from the DOMPurify the page loads. */
function purifyAllowlists() {
  if (allowlists) return allowlists;
  const acorn = require('acorn');
  const file = path.join(NODE_MODULES, 'dompurify', 'dist', 'purify.min.js');
  const tree = acorn.parse(fs.readFileSync(file, 'utf8'), { ecmaVersion: 'latest' });
  const lists = [];
  // The minified build writes its strings as quoted or plain template literals, and a long list
  // as one string split on a separator (`a.abbr.acronym`.split(`.`)).
  const text = item =>
    item?.type === 'Literal' && typeof item.value === 'string'
      ? item.value
      : item?.type === 'TemplateLiteral' && !item.expressions.length
        ? item.quasis[0].value.cooked
        : null;
  (function walk(node) {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'ArrayExpression' && node.elements.every(item => text(item) !== null)) {
      lists.push(node.elements.map(text));
    }
    const split =
      node.type === 'CallExpression' &&
      node.callee.type === 'MemberExpression' &&
      node.callee.property.name === 'split' &&
      text(node.callee.object) !== null &&
      text(node.arguments[0]) !== null;
    if (split) lists.push(text(node.callee.object).split(text(node.arguments[0])));
    for (const value of Object.values(node)) {
      for (const child of Array.isArray(value) ? value : [value]) walk(child);
    }
  })(tree);
  const find = (...names) => {
    const found = lists.filter(list => names.every(name => list.includes(name)));
    assert.equal(found.length, 1, `one DOMPurify list holds ${names}`);
    return found[0];
  };
  const lower = list => list.map(name => name.toLowerCase());
  allowlists = {
    tags: find('a', 'abbr', 'acronym'),
    attributes: find('accept', 'autocapitalize'),
    // DOMPurify's default FORBID_CONTENTS: a removed element of these takes its content with it.
    forbidContents: find('annotation-xml', 'audio', 'colgroup', 'xmp'),
    // Every tag DOMPurify knows: html, svg, svg filters, mathMl and the svg and mathMl tags it
    // lists as disallowed (lower case, as the HTML parser writes them), and every attribute: html,
    // svg, mathMl and xml.
    knownTags: [
      ...new Set(
        lower([
          ...find('a', 'abbr', 'acronym'),
          ...find('svg', 'altglyph'),
          ...find('feBlend', 'feColorMatrix'),
          ...find('animate', 'discard'),
          ...find('math', 'menclose'),
          ...find('maction', 'mlongdiv'),
        ]),
      ),
    ],
    knownAttributes: [
      ...new Set(
        lower([
          ...find('accept', 'autocapitalize'),
          ...find('accent-height', 'accumulate'),
          ...find('accentunder', 'bevelled'),
          ...find('xlink:href', 'xml:id'),
        ]),
      ),
    ],
  };
  return allowlists;
}

// The sweep's elements the HTML parser treats as void, written as a start tag alone.
const SWEEP_VOID = new Set([
  ...VOID,
  ...['base', 'basefont', 'bgsound', 'frame', 'image', 'keygen', 'param', 'source', 'track'],
]);
// Written as a start tag alone: in a body the parser ignores them or merges their attributes into
// the page's own element, and an end tag would end the body.
const SWEEP_START_ONLY = new Set(['html', 'head', 'body', 'frameset']);
// Created by the parser only inside a table, so the sweep writes them in one.
const TABLE_PARTS = new Set(['caption', 'colgroup', 'col', 'thead', 'tbody', 'tfoot', 'tr', 'th']);
TABLE_PARTS.add('td').add('table');
// Takes every byte after it as its text and cannot be closed, so it would swallow the rest of the
// fixture: left out of the sweep (DOMPurify drops it with its content, FORBID_CONTENTS).
const SWEEP_UNCLOSABLE = new Set(['plaintext']);
// Attributes DOMPurify judges by pattern, not by list: aria-*, data-* and event handlers, and style.
const SWEEP_PATTERN_ATTRIBUTES = [
  ...['aria-label', 'aria-controls', 'aria-describedby', 'aria-hidden', 'aria-owns'],
  ...['data-tip', 'data-go-view', 'data-view', 'style'],
  ...['onclick', 'onerror', 'onload', 'onfocus', 'onmouseover', 'ontoggle', 'onbeforetoggle'],
];

/**
 * The markup of the completeness sweep: tags, every tag DOMPurify knows, each holding the text b
 * (a table part inside a table, a void element alone); attributes, every attribute it knows plus
 * SWEEP_PATTERN_ATTRIBUTES, all on one span and on one table cell, each with the value #sweep (an
 * in-page fragment, so a URL attribute that stays is not a request).
 */
function sweepMarkup() {
  const { knownTags, knownAttributes } = purifyAllowlists();
  const sample = tag =>
    SWEEP_VOID.has(tag) || SWEEP_START_ONLY.has(tag) ? `<${tag}>` : `<${tag}>b</${tag}>`;
  const inline = knownTags.filter(tag => !TABLE_PARTS.has(tag) && !SWEEP_UNCLOSABLE.has(tag));
  const table =
    '<table><caption>b</caption><colgroup><col></colgroup><thead><tr><th>b</th></tr></thead>' +
    '<tbody><tr><td>b</td></tr></tbody><tfoot><tr><td>b</td></tr></tfoot></table>';
  const attributes = [...knownAttributes, ...SWEEP_PATTERN_ATTRIBUTES]
    .map(name => ` ${name}="#sweep"`)
    .join('');
  return {
    tags: `${inline.map(sample).join('')}${table}`,
    attributes: `<p><span${attributes}>s</span></p><table><tbody><tr><td${attributes}>t</td></tr></tbody></table>`,
    swept: {
      tags: knownTags.filter(tag => !SWEEP_UNCLOSABLE.has(tag)),
      attributes: [...knownAttributes, ...SWEEP_PATTERN_ATTRIBUTES],
    },
  };
}

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'" };
const decode = text =>
  text.replace(/&(amp|lt|gt|quot|apos|#39);/g, (_whole, name) => ENTITIES[name]);
const escapeText = text => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const escapeAttribute = text => text.replace(/&/g, '&amp;').replace(/"/g, '&quot;');

const TOKEN =
  /<!--[\s\S]*?-->|<\/([a-zA-Z][\w-]*)\s*>|<([a-zA-Z][\w-]*)((?:\s+[^\s"'>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)*)\s*\/?>|[^<]+|</g;
const ATTRIBUTE = /([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

/** Markup as nodes: { tag, attributes: [[name, value]], children } or a string of text. */
function parseMarkup(html) {
  const root = { tag: '#root', attributes: [], children: [] };
  const open = [root];
  for (const match of String(html).matchAll(TOKEN)) {
    const [whole, closing, tag, attributeText] = match;
    if (whole.startsWith('<!--')) continue;
    const parent = open.at(-1);
    if (closing) {
      const at = open.findLastIndex(node => node.tag === closing.toLowerCase());
      if (at > 0) open.length = at;
    } else if (tag) {
      const attributes = [...(attributeText || '').matchAll(ATTRIBUTE)].map(item => [
        item[1].toLowerCase(),
        decode(item[2] ?? item[3] ?? item[4] ?? ''),
      ]);
      const node = { tag: tag.toLowerCase(), attributes, children: [] };
      parent.children.push(node);
      if (!VOID.has(node.tag)) open.push(node);
    } else {
      parent.children.push(decode(whole));
    }
  }
  return root.children;
}

function serialize(nodes) {
  return nodes
    .map(node => {
      if (typeof node === 'string') return escapeText(node);
      const attributes = node.attributes
        .map(([name, value]) => ` ${name}="${escapeAttribute(value)}"`)
        .join('');
      if (VOID.has(node.tag)) return `<${node.tag}${attributes}>`;
      return `<${node.tag}${attributes}>${serialize(node.children)}</${node.tag}>`;
    })
    .join('');
}

/** The nodes as fake DOM nodes of document, appended to parent. */
function toFake(document, nodes, parent) {
  for (const node of nodes) {
    if (typeof node === 'string') {
      parent.append(document.createTextNode(node));
      continue;
    }
    const element = document.createElement(node.tag);
    for (const [name, value] of node.attributes) element.setAttribute(name, value);
    toFake(document, node.children, element);
    parent.append(element);
  }
  return parent;
}

function keptAttributes(tag, attributes, config, allowed) {
  const kept = [];
  for (const [name, raw] of attributes) {
    let value = raw.trim();
    const named = name === 'id' || name === 'name';
    if (config.SANITIZE_NAMED_PROPS && named && !value.startsWith(NAMED_PROPS_PREFIX)) {
      value = `${NAMED_PROPS_PREFIX}${value}`;
    }
    if ((config.FORBID_ATTR || []).includes(name)) continue;
    // Patch linkage (SAFE_FOR_XML, on by default): for is dropped except on label and output.
    if (name === 'for' && tag !== 'label' && tag !== 'output') continue;
    if (config.SANITIZE_DOM !== false && named && CLOBBERING_NAMES.includes(value)) continue;
    const aria = config.ALLOW_ARIA_ATTR !== false && /^aria-[\w-]+$/.test(name);
    const data = config.ALLOW_DATA_ATTR !== false && /^data-[\w.-]+$/.test(name);
    if (!allowed.has(name) && !data && !aria) continue;
    kept.push([name, value]);
  }
  return kept;
}

function sanitizeNodes(nodes, config, lists) {
  const out = [];
  for (const node of nodes) {
    if (typeof node === 'string') {
      out.push(node);
      continue;
    }
    const forbidden = lists.forbidTags.has(node.tag);
    if (forbidden || !lists.tags.has(node.tag)) {
      if (!lists.forbidContents.has(node.tag))
        out.push(...sanitizeNodes(node.children, config, lists));
      continue;
    }
    out.push({
      tag: node.tag,
      attributes: keptAttributes(node.tag, node.attributes, config, lists.attributes),
      children: sanitizeNodes(node.children, config, lists),
    });
  }
  return out;
}

/**
 * The tag and attribute lists DOMPurify works with for config: the html profile's, or the
 * configuration's own ALLOWED_TAGS and ALLOWED_ATTR. With an allow-list DOMPurify adds #text
 * (KEEP_CONTENT) and, when table is allowed, tbody, which it also takes out of FORBID_TAGS
 * (purify.cjs.js _parseConfig). It ignores the allow-list when USE_PROFILES is given too, with
 * only a console warning, so the stand-in throws on that and on a configuration with neither.
 */
function listsFor(config, profile) {
  const profiles = config.USE_PROFILES !== undefined;
  const allowList = 'ALLOWED_TAGS' in config || 'ALLOWED_ATTR' in config;
  assert.ok(!(profiles && allowList), 'USE_PROFILES overrides ALLOWED_TAGS and ALLOWED_ATTR');
  assert.ok(profiles || allowList, 'the stand-in models the html profile or an allow-list');
  const forbidContents = new Set(profile.forbidContents);
  if (profiles) {
    // The configuration comes from the page's vm context: compared as plain data.
    const named = JSON.stringify(config.USE_PROFILES);
    assert.equal(named, '{"html":true}', 'the stand-in models the html profile');
    return {
      tags: new Set(profile.tags),
      attributes: new Set(profile.attributes),
      forbidContents,
      forbidTags: new Set(config.FORBID_TAGS || []),
    };
  }
  assert.ok(Array.isArray(config.ALLOWED_TAGS), 'ALLOWED_TAGS is a list');
  assert.ok(Array.isArray(config.ALLOWED_ATTR), 'ALLOWED_ATTR is a list');
  const tags = new Set([...config.ALLOWED_TAGS.map(name => name.toLowerCase()), '#text']);
  const forbidTags = new Set(config.FORBID_TAGS || []);
  if (tags.has('table')) {
    tags.add('tbody');
    forbidTags.delete('tbody');
  }
  const attributes = new Set(config.ALLOWED_ATTR.map(name => name.toLowerCase()));
  return { tags, attributes, forbidContents, forbidTags };
}

/**
 * A DOMPurify for the fake DOM with the real html profile, or the allow-list a configuration
 * gives, and DOMPurify's attribute rules; calls lists each call.
 */
function purifyStandIn() {
  const profile = purifyAllowlists();
  const calls = [];
  return {
    calls,
    sanitize(html, config = {}) {
      const lists = listsFor(config, profile);
      calls.push({ html, config });
      return serialize(sanitizeNodes(parseMarkup(html), config, lists));
    },
  };
}

/**
 * The deny-list configuration the kernel passed before it named an allow-list: the html profile
 * with FORBID_TAGS and FORBID_ATTR. Kept, frozen, for the scenario that shows the allow-list
 * renders every corpus exactly as this did.
 */
const LEGACY_SANITIZE_CONFIG = Object.freeze({
  USE_PROFILES: Object.freeze({ html: true }),
  FORBID_TAGS: Object.freeze([
    'img',
    'style',
    'form',
    'input',
    'button',
    'iframe',
    'object',
    'audio',
    'video',
    'source',
    'track',
    'dialog',
    'textarea',
    'select',
    'datalist',
    'option',
    'optgroup',
    'details',
    'summary',
    'rp',
    'canvas',
    'meter',
    'progress',
    'template',
    'marquee',
    'font',
    'small',
    'sub',
    'sup',
    'nobr',
    'ruby',
    'rt',
    'big',
  ]),
  FORBID_ATTR: Object.freeze([
    'style',
    'srcset',
    'background',
    'hidden',
    'popover',
    'popovertarget',
    'popovertargetaction',
    'open',
    'for',
    'headers',
    'color',
    'bgcolor',
    'role',
    'inert',
    'tabindex',
    'size',
    'height',
    'width',
    'border',
  ]),
  ALLOW_ARIA_ATTR: false,
  ALLOW_DATA_ATTR: false,
  SANITIZE_NAMED_PROPS: true,
});

/**
 * The DOMPurify configuration web/public/ui-kernel.js passes for both Markdown entry points, as
 * the suites that pin it expect it (ui-kernel.test.cjs, ui-shell-invariants.test.cjs and
 * ui-shell-pages-invariants.test.cjs). It is written out here, not read from the kernel, so a
 * change to the kernel's lists fails those pins until it is made here too, once for all of them.
 */
const KERNEL_SANITIZE_CONFIG = Object.freeze({
  ALLOWED_TAGS: Object.freeze([
    ...['a', 'blockquote', 'br', 'code', 'del', 'em', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6'],
    ...['hr', 'li', 'ol', 'p', 'pre', 'strong', 'table', 'tbody', 'td', 'th', 'thead', 'tr'],
    ...['ul'],
    ...['abbr', 'acronym', 'address', 'area', 'article', 'aside', 'b', 'bdi', 'bdo', 'blink'],
    ...['body', 'caption', 'center', 'cite', 'col', 'colgroup', 'content', 'data', 'dd'],
    ...['decorator', 'dfn', 'dir', 'div', 'dl', 'dt', 'element', 'fieldset', 'figcaption'],
    ...['figure', 'footer', 'head', 'header', 'hgroup', 'html', 'i', 'ins', 'kbd', 'label'],
    ...['legend', 'main', 'map', 'mark', 'menu', 'menuitem', 'nav', 'output', 'picture', 'q'],
    ...['s', 'samp', 'search', 'section', 'shadow', 'slot', 'spacer', 'span', 'strike'],
    ...['tfoot', 'time', 'tt', 'u', 'var', 'wbr'],
  ]),
  ALLOWED_ATTR: Object.freeze([
    ...['align', 'alt', 'checked', 'class', 'disabled', 'href', 'src', 'start', 'title'],
    ...['type'],
    ...['accept', 'action', 'autocapitalize', 'autocomplete', 'autopictureinpicture'],
    ...['autoplay', 'capture', 'cellpadding', 'cellspacing', 'cite', 'clear', 'cols'],
    ...['colspan', 'command', 'commandfor', 'controls', 'controlslist', 'coords'],
    ...['crossorigin', 'datetime', 'decoding', 'default', 'dir', 'disablepictureinpicture'],
    ...['disableremoteplayback', 'download', 'draggable', 'enctype', 'enterkeyhint'],
    ...['exportparts', 'face', 'high', 'hreflang', 'id', 'inputmode', 'integrity', 'ismap'],
    ...['kind', 'label', 'lang', 'list', 'loading', 'loop', 'low', 'max', 'maxlength'],
    ...['media', 'method', 'min', 'minlength', 'multiple', 'muted', 'name', 'nonce'],
    ...['noshade', 'novalidate', 'nowrap', 'optimum', 'part', 'pattern', 'placeholder'],
    ...['playsinline', 'poster', 'preload', 'pubdate', 'radiogroup', 'readonly', 'rel'],
    ...['required', 'rev', 'reversed', 'rows', 'rowspan', 'spellcheck', 'scope', 'selected'],
    ...['shape', 'sizes', 'slot', 'span', 'srclang', 'step', 'summary', 'translate'],
    ...['usemap', 'valign', 'value', 'wrap', 'xmlns'],
  ]),
  ALLOW_ARIA_ATTR: false,
  ALLOW_DATA_ATTR: false,
  SANITIZE_NAMED_PROPS: true,
});

module.exports = {
  CLOBBERING_NAMES,
  KERNEL_SANITIZE_CONFIG,
  LEGACY_SANITIZE_CONFIG,
  NAMED_PROPS_PREFIX,
  parseMarkup,
  purifyAllowlists,
  purifyStandIn,
  realMarked,
  serialize,
  sweepMarkup,
  toFake,
};
