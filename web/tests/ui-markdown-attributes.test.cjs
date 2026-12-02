'use strict';

/*
 * Feature: which attributes of untrusted Markdown reach the page through the kernel.
 *
 * Model answers, finding and ticket text and report bodies become markup only through the
 * kernel's renderReportMarkdown and renderChatMarkdown. These scenarios run the vendored marked,
 * a stand-in for DOMPurify's attribute rules over its real html profile
 * (helpers/markdown-sanitizer.cjs) and the real web/public/ui-kernel.js in the fake DOM, and say
 * what a fragment keeps. The fake DOM computes no styles, so a row says what survives sanitizing;
 * the rendering proof's Markdown fixture shows the effect in Chromium.
 *
 * The class table is built from the four stylesheets with the CSS reader, so a rule added later
 * joins it: every class whose rule hides an element, takes it out of its fragment's box, or names
 * the application's own chrome.
 */

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { DetailEvent, FakeElement, createDocument, loadPublicScript } = require('./helpers/dom.cjs');
const { parseCss } = require('./helpers/css-reader.cjs');
const {
  parseMarkup,
  purifyStandIn,
  realMarked,
  toFake,
} = require('./helpers/markdown-sanitizer.cjs');

const PUBLIC = path.join(__dirname, '..', 'public');
const STYLESHEETS = ['styles.css', 'platform.css', 'controls.css', 'login.css'];
const ENTRIES = ['renderReportMarkdown', 'renderChatMarkdown'];

// Stands in for the browser's parser: sanitised markup becomes child elements.
class ParsedElement extends FakeElement {
  get innerHTML() {
    return super.innerHTML;
  }

  set innerHTML(value) {
    super.innerHTML = value;
    toFake(this.ownerDocument, parseMarkup(value), this);
  }
}

/** ui-kernel.js in a fresh page with the vendored marked and the DOMPurify stand-in. */
function markdownPage() {
  const document = createDocument({ Element: ParsedElement, allowInnerHTML: true });
  const marked = realMarked();
  const DOMPurify = purifyStandIn();
  const window = { marked, DOMPurify };
  loadPublicScript('ui-kernel.js', {
    document,
    window,
    URL,
    CustomEvent: DetailEvent,
    marked,
    DOMPurify,
  });
  const kernel = window.ThreatlintKernel;
  const render = (entry, text) => {
    const container = document.createElement('div');
    kernel[entry](container, text);
    return container;
  };
  return { render, DOMPurify };
}

// ---------------------------------------------------------------------------------------------
// The classes the stylesheets define, by what borrowing one would do
// ---------------------------------------------------------------------------------------------

const ZERO = /^0(?:px|%|r?em)?$/;
const NEGATIVE = /(?:^|[\s(,])-(?:\d|\.\d)/;
const OFFSET =
  /^(?:margin|inset|top|right|bottom|left)(?:-(?:top|right|bottom|left|block|inline))?(?:-(?:start|end))?$/;
const CHROME = /(?:^|-)(?:toast|dialog|modal|nav|navigation|button|btn|badge|status)(?:-|$)/;

/** display none, visibility hidden, opacity 0, a zero size, or a clip. */
function hides({ property, value }) {
  if (property === 'display') return value === 'none';
  if (property === 'visibility') return value === 'hidden';
  if (property === 'opacity') return /^0(?:\.0+)?%?$/.test(value);
  if (/^(?:max-)?(?:width|height)$/.test(property)) return ZERO.test(value);
  if (property === 'clip' || property === 'clip-path') return !/^(?:auto|none)$/.test(value);
  return false;
}

/** position fixed, sticky or absolute, a negative margin or offset, or a z-index. */
function displaces({ property, value }) {
  if (property === 'position') return /^(?:fixed|sticky|absolute)$/.test(value);
  if (property === 'z-index') return true;
  return OFFSET.test(property) && NEGATIVE.test(value);
}

/** The classes a selector puts on its subject (the last compound), pseudo-class arguments aside. */
function subjectClasses(selector) {
  const subject =
    selector
      .replace(/\([^()]*\)/g, '')
      .split(/[\s>+~]+/)
      .at(-1) || '';
  return [...subject.matchAll(/\.([A-Za-z_][\w-]*)/g)].map(match => match[1]);
}

function everyClass(selector) {
  const bare = selector.replace(/\([^()]*\)/g, '');
  return [...bare.matchAll(/\.([A-Za-z_][\w-]*)/g)].map(match => match[1]);
}

/** { hides, displaces, chrome }: sorted class names from the four stylesheets. */
function stylesheetClasses() {
  const groups = { hides: new Set(), displaces: new Set(), chrome: new Set() };
  for (const sheet of STYLESHEETS) {
    const { rules } = parseCss(fs.readFileSync(path.join(PUBLIC, sheet), 'utf8'));
    for (const rule of rules) {
      for (const selector of rule.selector.split(/,(?![^(]*\))/)) {
        for (const name of subjectClasses(selector)) {
          if (rule.declarations.some(hides)) groups.hides.add(name);
          if (rule.declarations.some(displaces)) groups.displaces.add(name);
        }
        for (const name of everyClass(selector)) if (CHROME.test(name)) groups.chrome.add(name);
      }
    }
  }
  return Object.fromEntries(Object.entries(groups).map(([key, set]) => [key, [...set].sort()]));
}

const GROUPS = {
  hides: {
    given: 'hides an element (display none, visibility hidden, opacity 0, a zero or clipped size)',
    members: ['hidden', 'operations-sr-only', 'fp-progress-seg'],
  },
  displaces: {
    given:
      'takes an element out of its box (fixed, sticky or absolute, a negative offset, z-index)',
    members: ['toast', 'sidebar', 'settings-nav', 'skip-link', 'tip-popover', 'chart-tooltip'],
  },
  chrome: {
    given: 'names the application chrome (toast, dialog, modal, navigation, button, badge, status)',
    members: ['toast', 'nav-item', 'button', 'severity-badge', 'fp-status-ok', 'report-dialog'],
  },
};

// What a fragment that carries one of these classes keeps today, in each entry point.
const BORROWED = { renderReportMarkdown: true, renderChatMarkdown: true };

describe('Feature: a class the stylesheets define, carried by untrusted Markdown, as it is today', () => {
  const classes = stylesheetClasses();

  it('Scenario: Given the four stylesheets, when their class selectors are grouped, then each group holds the classes it is known to, so the table below cannot pass empty', () => {
    for (const [group, { members }] of Object.entries(GROUPS)) {
      for (const name of members) assert.ok(classes[group].includes(name), `${group}: ${name}`);
    }
    // .toast is fixed, above the page, and looks like the application's own notice.
    assert.ok(classes.displaces.includes('toast') && classes.chrome.includes('toast'));
  });

  for (const [group, { given }] of Object.entries(GROUPS)) {
    it(`Scenario: Given every class whose rule ${given}, when a Markdown fragment carries it through each entry point, then whether the element reaches the DOM with that class is exactly BORROWED, and the element and its text always stay`, () => {
      const { render } = markdownPage();
      const table = {};
      for (const name of classes[group]) {
        table[name] = {};
        for (const entry of ENTRIES) {
          const paragraph = render(entry, `<p class="${name}">borrowed</p>`).querySelector('p');
          assert.equal(paragraph?.textContent, 'borrowed', `${entry}: ${name}`);
          table[name][entry] = paragraph.classList.contains(name);
        }
      }
      const expected = Object.fromEntries(classes[group].map(name => [name, BORROWED]));
      assert.deepEqual(table, expected);
    });
  }
});

describe('Feature: the classes the Markdown renderer itself emits', () => {
  it('Scenario: Given headings, fenced and indented code (with and without a language, with an info string and with markup in it), tables with alignment, task lists, a footnote, strike-through, an autolink and a rule, when the vendored marked parses them with the kernel options, then the only class it writes is one language-<word> on the code element of a fenced block', () => {
    const marked = realMarked();
    const corpus = [
      '# Heading\n\n## Two',
      '```js\nconst x = 1;\n```',
      '~~~python\nx\n~~~',
      '```\nplain\n```',
      '    indented',
      '```js title="x" {1}\nconst x\n```',
      '```"><b>x\nx\n```',
      '```hidden toast\nx\n```',
      '| a | b | c |\n| :- | :-: | -: |\n| 1 | 2 | 3 |',
      '- [ ] todo\n- [x] done',
      'Term[^1]\n\n[^1]: note',
      '~~strike~~, `code`, <https://x.test> and www.example.test',
      '---\n\n> quote',
    ];
    const found = [];
    (function collect(nodes) {
      for (const node of nodes) {
        if (typeof node === 'string') continue;
        for (const [name, value] of node.attributes) {
          if (name === 'class') found.push(`${node.tag} ${value}`);
        }
        collect(node.children);
      }
    })(corpus.flatMap(text => parseMarkup(marked.parse(text, { gfm: true, breaks: false }))));
    assert.deepEqual(found, [
      'code language-js',
      'code language-python',
      'code language-js',
      'code language-"><b>x',
      'code language-hidden',
    ]);
  });

  for (const entry of ENTRIES) {
    it(`Scenario: Given a fenced code block in js, when ${entry} renders it, then its code element keeps class language-js and its text`, () => {
      const { render } = markdownPage();
      const code = render(entry, '```js\nconst x = 1;\n```').querySelector('pre code');
      assert.equal(code.className, 'language-js');
      assert.equal(code.textContent, 'const x = 1;\n');
    });
  }
});
