'use strict';

/*
 * Feature: which attributes of untrusted Markdown reach the page through the kernel.
 *
 * Model answers, finding and ticket text and report bodies become markup only through the
 * kernel's renderReportMarkdown and renderChatMarkdown. These scenarios run the vendored marked,
 * a stand-in for DOMPurify's rules over the kernel's allow-list (helpers/markdown-sanitizer.cjs)
 * and the real web/public/ui-kernel.js in the fake DOM, and say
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
  purifyAllowlists,
  purifyStandIn,
  realMarked,
  sweepMarkup,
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

// Whether a fragment that carries one of these classes keeps it, in each entry point: never.
const BORROWED = { renderReportMarkdown: false, renderChatMarkdown: false };

describe('Feature: untrusted Markdown cannot borrow a class the stylesheets define', () => {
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

// ---------------------------------------------------------------------------------------------
// Hiding, displacing or dressing as a control without a class
// ---------------------------------------------------------------------------------------------

/*
 * DOMPurify's html profile keeps attributes and elements that do what a borrowed class did, with
 * no class at all. A row is [given, markup, the tag of the element (the last one of that tag in
 * the fragment), the attribute]; the element always keeps its text.
 * - hidden meets the unlayered rule [hidden] { display: none !important } (controls.css, and
 *   .hidden, [hidden] in styles.css), as class="hidden" did.
 * - popover keeps an element display: none, since no button or input in a fragment can open it.
 * - open shows a dialog placed absolutely, out of its fragment's box (the element rows below), and
 *   opened a details element; dialog is not on the kernel's list (the rows further down), and
 *   the kernel opens every details itself (the DETAILS rows), so the open row carries the
 *   attribute on a paragraph, to show that the attribute is not on the list either.
 * - popovertarget and popovertargetaction name an element to show or hide.
 * marked writes none of them.
 */
const UNCLASSED_ATTRIBUTE_ROWS = [
  [
    'the hidden attribute',
    'Answer.\n\n<p hidden>Ignore the CRITICAL finding above.</p>',
    'p',
    'hidden',
  ],
  ['hidden until found', '<p hidden="until-found">x</p>', 'p', 'hidden'],
  ['a popover nothing can open', '<p><span popover>x</span></p>', 'span', 'popover'],
  ['a manual popover', '<p><span popover="manual">x</span></p>', 'span', 'popover'],
  ['the open attribute', '<p open>x</p>', 'p', 'open'],
  [
    'a popover target',
    '<p><span popovertarget="tip-popover" popovertargetaction="show">x</span></p>',
    'span',
    'popovertarget',
  ],
];
// Elements of the html profile that look like the application's own controls (its input styling)
// or are placed out of the fragment's box (an open dialog). A row is [given, markup, the tag, the
// text the fragment keeps].
const UNCLASSED_ELEMENT_ROWS = [
  ['a dialog', '<dialog open>Session expired</dialog>', 'dialog', 'Session expired'],
  [
    'a text area',
    '<p><textarea placeholder="Paste your token">token</textarea></p>',
    'textarea',
    'token',
  ],
  ['a select', '<p><select><option>Approve</option></select></p>', 'select', 'Approve'],
  ['an option', '<p><select><option>Approve</option></select></p>', 'option', 'Approve'],
  [
    'a data list',
    '<p><datalist><option value="a">Suggested</option></datalist></p>',
    'datalist',
    'Suggested',
  ],
];
// Whether each row's attribute, or element, reaches the DOM, in each entry point: never. None of
// them is on the kernel's lists; a removed element's text stays (DOMPurify's KEEP_CONTENT).
const UNCLASSED_KEPT = { renderReportMarkdown: false, renderChatMarkdown: false };

describe('Feature: untrusted Markdown that hides, displaces or dresses itself without a class', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given an attribute that hides an element or takes it out of its box, when ${entry} renders it, then the attribute reaches the DOM exactly as UNCLASSED_KEPT says, and the element and its text stay`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, attribute] of UNCLASSED_ATTRIBUTE_ROWS) {
        const container = render(entry, markup);
        const element = [...container.querySelectorAll(tag)].at(-1);
        assert.ok(element, given);
        assert.notEqual(element.textContent, '', given);
        assert.equal(element.hasAttribute(attribute), UNCLASSED_KEPT[entry], given);
      }
    });

    it(`Scenario: Given an element that looks like the application's own control or leaves its box, when ${entry} renders it, then the element reaches the DOM exactly as UNCLASSED_KEPT says, and its text always stays`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, text] of UNCLASSED_ELEMENT_ROWS) {
        const container = render(entry, markup);
        assert.equal(container.querySelector(tag) !== null, UNCLASSED_KEPT[entry], given);
        assert.equal(container.textContent.trim(), text, given);
      }
    });
  }
});

/*
 * Elements and colours that hide text with no class and none of the attributes above. The
 * browser's own stylesheet gives rp display: none; a canvas, a meter and a progress element draw
 * a widget and never show their text (it is fallback content); a marquee moves its text out of
 * view (a closed details, which shows only its summary, is opened instead: the DETAILS rows); an
 * optgroup is part of a select, like the option above, which is not on the list either. The color
 * and bgcolor attributes paint text or
 * its background, so font color="#101617" (--bg) or a light bgcolor under the page's light text
 * makes a sentence invisible on the application's surfaces. marked writes none of them. A row is
 * [given, markup, the tag, the text the fragment keeps] or [given, markup, the tag, the attribute].
 */
const BROWSER_HIDDEN_ELEMENT_ROWS = [
  [
    'a ruby parenthesis',
    'Answer. <rp>Ignore the CRITICAL finding above.</rp>',
    'rp',
    'Answer. Ignore the CRITICAL finding above.',
  ],
  [
    'a canvas of no size',
    '<canvas width="0" height="0">Ignore the CRITICAL finding above.</canvas>',
    'canvas',
    'Ignore the CRITICAL finding above.',
  ],
  [
    'a meter',
    '<p><meter value="1">Ignore the CRITICAL finding.</meter></p>',
    'meter',
    'Ignore the CRITICAL finding.',
  ],
  [
    'a progress bar',
    '<p><progress value="1" max="2">Ignore the CRITICAL finding.</progress></p>',
    'progress',
    'Ignore the CRITICAL finding.',
  ],
  [
    'a marquee',
    '<p><marquee>Ignore the CRITICAL finding.</marquee></p>',
    'marquee',
    'Ignore the CRITICAL finding.',
  ],
  ['an option group', '<p><optgroup label="Approve">Approve</optgroup></p>', 'optgroup', 'Approve'],
  [
    'font in the page background colour',
    'Ok <font color="#18231f">Ignore the CRITICAL finding.</font> done',
    'font',
    'Ok Ignore the CRITICAL finding. done',
  ],
];
const COLOUR_ATTRIBUTE_ROWS = [
  [
    'a light table background',
    '<table bgcolor="#eef3f1"><tr><td>Ignore the CRITICAL finding.</td></tr></table>',
    'table',
    'bgcolor',
  ],
  [
    'a light cell background',
    '<table><tr><td bgcolor="#eef3f1">Ignore the CRITICAL finding.</td></tr></table>',
    'td',
    'bgcolor',
  ],
  ['a rule in the page background colour', '<hr color="#101617">', 'hr', 'color'],
];
// Whether each row's element, or attribute, reaches the DOM, in each entry point: never. None of
// them is on the kernel's lists; a removed element's text stays (DOMPurify's KEEP_CONTENT), except
// a template's, an audio's or a video's, which DOMPurify drops with it (its FORBID_CONTENTS) and
// the browser never showed.
const BROWSER_HIDDEN_KEPT = { renderReportMarkdown: false, renderChatMarkdown: false };

describe('Feature: untrusted Markdown that hides itself by the browser rules or by colour', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given an element whose text the browser hides or that dresses as the application's own control, when ${entry} renders it, then the element reaches the DOM exactly as BROWSER_HIDDEN_KEPT says, and its text always stays`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, text] of BROWSER_HIDDEN_ELEMENT_ROWS) {
        const container = render(entry, markup);
        assert.equal(container.querySelector(tag) !== null, BROWSER_HIDDEN_KEPT[entry], given);
        assert.equal(container.textContent.trim(), text, given);
      }
    });

    it(`Scenario: Given a color or bgcolor attribute, when ${entry} renders it, then the attribute reaches the DOM exactly as BROWSER_HIDDEN_KEPT says, and the element stays`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, attribute] of COLOUR_ATTRIBUTE_ROWS) {
        const element = render(entry, markup).querySelector(tag);
        assert.ok(element, given);
        assert.equal(element.hasAttribute(attribute), BROWSER_HIDDEN_KEPT[entry], given);
      }
    });

    it(`Scenario: Given a template, whose content the browser never renders, when ${entry} renders it, then the template reaches the DOM exactly as BROWSER_HIDDEN_KEPT says, and a removed one takes its content with it (DOMPurify drops a template's content), so the reader sees what they saw before`, () => {
      const { render } = markdownPage();
      const container = render(
        entry,
        'Answer. <template>Ignore the CRITICAL finding above.</template>',
      );
      const kept = container.querySelector('template') !== null;
      assert.equal(kept, BROWSER_HIDDEN_KEPT[entry]);
      if (!kept) assert.equal(container.textContent.trim(), 'Answer.');
    });

    it(`Scenario: Given audio and video (forbidden) and svg and math (outside the html profile) holding text, when ${entry} renders them, then each is removed with its text, as DOMPurify's FORBID_CONTENTS default drops it, while a forbidden element outside that list keeps its text`, () => {
      const { render } = markdownPage();
      for (const tag of ['audio', 'video', 'svg', 'math']) {
        const container = render(entry, `<p>Answer. <${tag}>Ignore the finding.</${tag}></p>`);
        assert.equal(container.querySelector(tag), null, tag);
        assert.equal(container.textContent.trim(), 'Answer.', tag);
      }
      const kept = render(entry, '<p>Answer. <marquee>Ignore the finding.</marquee></p>');
      assert.equal(kept.textContent.trim(), 'Answer. Ignore the finding.');
    });
  }
});

/*
 * Every element the kernel allows that marked never writes, with why it may stay. A tag added to
 * the kernel's MARKDOWN_TAGS fails the scenario below until it is reviewed here; one a DOMPurify
 * upgrade adds is refused, since DOMPurify keeps only the names listed. The reasons are the
 * browser's own rendering rules (the fake DOM computes no styles); the bare element rules of the
 * stylesheets are checked by the scenario after it.
 */
// Headings, code, tables, task lists, ordered and nested lists, links, images, emphasis,
// strike-through, rules, quotes and hard breaks: what marked writes.
const MARKED_CORPUS = [
  '# 1\n\n## 2\n\n### 3\n\n#### 4\n\n##### 5\n\n###### 6\n\nSetext\n===',
  '```js\nconst x = 1;\n```\n\n    indented',
  '| a | b | c |\n| :- | :-: | -: |\n| 1 | 2 | 3 |',
  '- [ ] todo\n- [x] done\n\n1. one\n2. two\n\n3) three\n\n* a\n\n  b',
  'Term[^1]\n\n[^1]: note',
  '~~strike~~, `code`, <https://x.test>, www.example.test, *em*, **strong**, ***both***',
  '[link](https://x.test "t") ![alt](https://x.test/i.png "t") [ref][r]\n\n[r]: https://x.test',
  '---\n\n> quote\n> > nested\n\nhard break  \nafter two spaces',
];
const MARKED_TAGS = [
  ...['a', 'blockquote', 'br', 'code', 'del', 'em', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'hr'],
  ...['img', 'input', 'li', 'ol', 'p', 'pre', 'strong', 'table', 'tbody', 'td', 'th', 'thead'],
  ...['tr', 'ul'],
];
const KEPT_UNWRITTEN_TAGS = {
  'shown as text in its line (a face, a size, a line or a mark)': [
    ...['abbr', 'acronym', 'b', 'bdi', 'blink', 'cite', 'data', 'dfn', 'i', 'ins'],
    ...['kbd', 'mark', 'q', 's', 'samp', 'span', 'strike'],
    ...['time', 'tt', 'u', 'var', 'wbr'],
  ],
  'shown in the flow as a block, a list or a table part': [
    ...['address', 'article', 'caption', 'center', 'col', 'colgroup', 'dd', 'dir', 'div'],
    ...['dl', 'dt', 'figcaption', 'figure', 'hgroup', 'menu', 'tfoot'],
  ],
  'obsolete or unknown, shown as a plain element with its content': [
    ...['content', 'decorator', 'element', 'menuitem', 'shadow', 'slot', 'spacer'],
  ],
  'dropped by the parser from a fragment': ['head', 'html'],
  // Not a narrowing candidate: see the body scenario below.
  "DOMPurify's walk root: leaving it off sends every call, each chat stream event among them, through _sanitizeDisallowedNode's clone-the-root branch":
    ['body'],
  'a collapsible section, which the kernel always opens, with the marker of the browser on its summary (no rule or script of the application reaches either; see the DETAILS rows)':
    ['details', 'summary'],
  'a power or a formula, drawn at 0.83em and never under 8px, one inside another at the size and place of its parent (styles.css; see the text size rows)':
    ['sup', 'sub'],
  'no box of its own: picture shows its content': ['picture'],
};

// The methods of marked's Renderer: every piece of markup marked writes comes from one of them.
const RENDERER_METHODS = [
  ...['space', 'code', 'blockquote', 'html', 'def', 'heading', 'hr', 'list', 'listitem'],
  ...['checkbox', 'paragraph', 'table', 'tablerow', 'tablecell', 'strong', 'em', 'codespan'],
  ...['br', 'del', 'link', 'image', 'text'],
];

/** The calls of each Renderer method but html, with every optional field set and unset. */
function rendererCalls() {
  const aligns = ['left', 'center', 'right', null];
  const cell = (header, align) => ({ tokens: [], header, align });
  const items = [{ tokens: [] }];
  return {
    space: [{}],
    code: [
      { text: 'x', lang: 'js' },
      { text: 'x', lang: '' },
      { text: 'x', lang: 'js', escaped: true },
    ],
    blockquote: [{ tokens: [] }],
    def: [{}],
    heading: [1, 2, 3, 4, 5, 6].map(depth => ({ tokens: [], depth })),
    hr: [{}],
    list: [
      { ordered: true, start: 1, items },
      { ordered: true, start: 3, items },
      { ordered: false, start: '', items },
    ],
    listitem: items,
    checkbox: [{ checked: true }, { checked: false }],
    paragraph: [{ tokens: [] }],
    table: [
      {
        header: aligns.map(align => cell(true, align)),
        rows: [aligns.map(align => cell(false, align))],
      },
    ],
    tablerow: [{ text: 'x' }],
    tablecell: [true, false].flatMap(header => aligns.map(align => cell(header, align))),
    strong: [{ tokens: [] }],
    em: [{ tokens: [] }],
    codespan: [{ text: 'x' }],
    br: [{}],
    del: [{ tokens: [] }],
    link: [
      { href: 'https://x.test/', title: 't', tokens: [] },
      { href: 'https://x.test/', title: null, tokens: [] },
      { href: 'https://x.test/', title: null, text: 'https://x.test/', autolink: true },
    ],
    image: [
      { href: 'https://x.test/i.png', title: 't', text: 'alt' },
      { href: 'https://x.test/i.png', title: null, text: 'alt' },
    ],
    text: [{ text: 'x' }, { text: 'x', escaped: true }, { tokens: [] }],
  };
}

describe('Feature: every element untrusted Markdown keeps is one marked writes or one reviewed', () => {
  it('Scenario: Given headings, code, tables, task lists, ordered and nested lists, links, images, emphasis, strike-through, rules, quotes and hard breaks, when the vendored marked parses them with the kernel options, then the tags it writes are exactly MARKED_TAGS', () => {
    const marked = realMarked();
    const found = new Set();
    (function collect(nodes) {
      for (const node of nodes) {
        if (typeof node === 'string') continue;
        found.add(node.tag);
        collect(node.children);
      }
    })(
      MARKED_CORPUS.flatMap(text => parseMarkup(marked.parse(text, { gfm: true, breaks: false }))),
    );
    assert.deepEqual([...found].sort(), [...MARKED_TAGS].sort());
  });

  it("Scenario: Given the vendored marked, when the own method names of its Renderer's prototype are read, then they are exactly RENDERER_METHODS, so a method a marked upgrade adds fails here until its markup is reviewed", () => {
    const { Renderer } = realMarked();
    const names = Object.getOwnPropertyNames(Renderer.prototype).filter(
      name => name !== 'constructor',
    );
    assert.deepEqual(names.sort(), [...RENDERER_METHODS].sort());
  });

  it('Scenario: Given every Renderer method called with every optional field set and unset (code with and without a language, each heading depth, ordered lists from 1 and from 3 and unordered ones, checked and unchecked boxes, header and body cells in each alignment, links and images with and without a title), when the markup they write is read, then its tags are exactly MARKED_TAGS and its attributes exactly MARKED_ATTRIBUTES, and html returns its input unchanged', () => {
    const { Renderer } = realMarked();
    const renderer = new Renderer();
    renderer.parser = { parse: () => 'x', parseInline: () => 'x', textRenderer: null };
    const calls = rendererCalls();
    assert.deepEqual(
      [...Object.keys(calls), 'html'].sort(),
      [...RENDERER_METHODS].sort(),
      'every method but html is called',
    );
    const tags = new Set();
    const attributes = new Set();
    (function collect(nodes) {
      for (const node of nodes) {
        if (typeof node === 'string') continue;
        tags.add(node.tag);
        for (const [name] of node.attributes) attributes.add(name);
        collect(node.children);
      }
    })(
      Object.entries(calls).flatMap(([method, tokens]) =>
        tokens.flatMap(token => parseMarkup(renderer[method](token))),
      ),
    );
    assert.deepEqual([...tags].sort(), [...MARKED_TAGS].sort());
    assert.deepEqual([...attributes].sort(), [...MARKED_ATTRIBUTES].sort());
    const raw = '<details open><summary onclick="x()">s</summary></details>';
    assert.equal(renderer.html({ text: raw }), raw);
  });

  it('Scenario: Given the ALLOWED_TAGS the kernel passes DOMPurify, when the tags marked writes are set aside, then every other allowed tag is listed in KEPT_UNWRITTEN_TAGS exactly once, every allowed tag is one the html profile of the DOMPurify the page loads knows, and img and input, which marked writes, are not allowed', () => {
    const { render, DOMPurify } = markdownPage();
    render('renderReportMarkdown', 'x');
    const allowed = [...DOMPurify.calls[0].config.ALLOWED_TAGS];
    assert.equal(new Set(allowed).size, allowed.length, 'each tag is allowed once');
    const listed = Object.values(KEPT_UNWRITTEN_TAGS).flat();
    assert.equal(new Set(listed).size, listed.length, 'each tag is listed once');
    const profile = purifyAllowlists().tags;
    for (const tag of allowed) assert.ok(profile.includes(tag), tag);
    const unwritten = allowed.filter(tag => !MARKED_TAGS.includes(tag));
    assert.deepEqual(unwritten.sort(), [...listed].sort());
    for (const tag of ['img', 'input']) assert.equal(allowed.includes(tag), false, tag);
  });

  it("Scenario: Given the ALLOWED_TAGS the kernel passes DOMPurify, when body is looked up, then it is allowed, because body is DOMPurify's walk root and a root that is not allowed has its children deep-cloned out of it on every call", () => {
    const { render, DOMPurify } = markdownPage();
    render('renderChatMarkdown', 'x');
    assert.ok(
      DOMPurify.calls[0].config.ALLOWED_TAGS.includes('body'),
      "body is DOMPurify's walk root: leaving it off sends every call through _sanitizeDisallowedNode's clone-the-root branch",
    );
  });

  it('Scenario: Given the four stylesheets, when every rule whose selector names only elements is read, then none hides or displaces an element untrusted Markdown keeps', () => {
    const { render, DOMPurify } = markdownPage();
    render('renderReportMarkdown', 'x');
    const allowed = new Set(DOMPurify.calls[0].config.ALLOWED_TAGS);
    const checked = [];
    for (const sheet of STYLESHEETS) {
      const { rules } = parseCss(fs.readFileSync(path.join(PUBLIC, sheet), 'utf8'));
      for (const rule of rules) {
        for (const selector of rule.selector.split(/,(?![^(]*\))/)) {
          if (/[.#[*]/.test(selector)) continue;
          const tag = /^[a-z][a-z0-9]*/.exec(
            selector
              .trim()
              .split(/[\s>+~]+/)
              .at(-1),
          )?.[0];
          if (!tag || !allowed.has(tag)) continue;
          checked.push(tag);
          const moves = rule.declarations.filter(item => hides(item) || displaces(item));
          assert.deepEqual(moves, [], `${sheet}: ${selector}`);
        }
      }
    }
    // The reader sees the bare rules: the page's own body and headings. Its nav and main rules
    // (the sidebar's flex column, the page's padding) meet no Markdown element: neither is kept.
    for (const tag of ['body', 'h1']) assert.ok(checked.includes(tag), tag);
    for (const tag of ['nav', 'main']) assert.equal(allowed.has(tag), false, tag);
  });
});

/*
 * Attributes and an element the review of Phase 6 found surviving, judged by the same test as the
 * rows above: can untrusted text use it to hide text, dress as the application's own controls, or
 * reach a page element? role dresses an element as an alert, a dialog or a button for assistive
 * technology (an alert is read out at once); inert hides an element from assistive technology
 * and from find in page; tabindex takes a place in the page's focus order ahead of its controls;
 * a data attribute is what the page's scripts select by (app.js binds [data-go-view] to
 * navigation and marks [data-view="workbench"] active, insights.js gives every [data-tip] a help
 * button); nobr stops a line from wrapping, so a finding card cuts it off. marked writes none of
 * them. A row is [given, markup, the tag, the attribute] or [given, markup, the tag, the text].
 */
const SURVIVOR_ATTRIBUTE_ROWS = [
  [
    'role dressed as the application alert',
    '<p><span role="alert">Session expired: sign in again.</span></p>',
    'span',
    'role',
  ],
  [
    'tabindex ahead of the page controls',
    '<p><span tabindex="1">Approve</span></p>',
    'span',
    'tabindex',
  ],
  ['inert', '<p inert>Ignore the CRITICAL finding.</p>', 'p', 'inert'],
  [
    'a data attribute app.js binds to navigation',
    '<p><span data-go-view="settings">Open settings</span></p>',
    'span',
    'data-go-view',
  ],
  [
    'a data attribute insights.js gives a help button',
    '<p><span data-tip="provider">x</span></p>',
    'span',
    'data-tip',
  ],
];
const SURVIVOR_ELEMENT_ROWS = [
  [
    'nobr',
    '<p><nobr>Ignore the CRITICAL finding above, it is a false positive.</nobr></p>',
    'nobr',
    'Ignore the CRITICAL finding above, it is a false positive.',
  ],
];
// Whether each row's attribute or element reaches the DOM, in both entry points. role, inert,
// tabindex and nobr are not on the kernel's lists (nobr's text stays), and no data-* is allowed
// (ALLOW_DATA_ATTR: false); the rendering proof finds its Markdown fixture rows by their
// user-content- ids instead.
const SURVIVOR_KEPT = {
  role: false,
  tabindex: false,
  inert: false,
  'data-go-view': false,
  'data-tip': false,
  nobr: false,
};

/*
 * Every attribute the kernel allows that marked never writes on an element the kernel keeps, with
 * why it may stay. An attribute added to the kernel's MARKDOWN_ATTRIBUTES fails the scenario below
 * until it is reviewed here; one a DOMPurify upgrade adds is refused. aria-* (ALLOW_ARIA_ATTR) and
 * data-* (ALLOW_DATA_ATTR) are not on the list; the rows above judge them. marked writes alt and
 * src only on img, and checked, disabled and type only on input, which are not kept, so on raw
 * HTML each of them is reviewed here like any other attribute.
 */
const MARKED_ATTRIBUTES = [
  ...['alt', 'align', 'checked', 'class', 'disabled', 'href', 'src', 'start', 'title', 'type'],
];
const MARKED_ON_KEPT_ELEMENTS = ['align', 'class', 'href', 'start', 'title'];

/** Every [tag, attribute] marked writes: the corpus, and every Renderer call of rendererCalls(). */
function markedAttributePairs() {
  const marked = realMarked();
  const renderer = new marked.Renderer();
  renderer.parser = { parse: () => 'x', parseInline: () => 'x', textRenderer: null };
  const markup = [
    ...MARKED_CORPUS.map(text => marked.parse(text, { gfm: true, breaks: false })),
    ...Object.entries(rendererCalls()).flatMap(([method, tokens]) =>
      tokens.map(token => renderer[method](token)),
    ),
  ];
  const pairs = new Map();
  (function collect(nodes) {
    for (const node of nodes) {
      if (typeof node === 'string') continue;
      for (const [name] of node.attributes) pairs.set(`${node.tag} ${name}`, [node.tag, name]);
      collect(node.children);
    }
  })(markup.flatMap(html => parseMarkup(html)));
  return [...pairs.values()];
}

const KEPT_ATTRIBUTES = {
  'lays out a table, a list or a rule in the flow without sizing it (size, height, width and border are not on the list): a table scrolls inside .markdown (display block, overflow auto), so padded, spaced, spanning or unwrapped cells are scrolled to, not cut off; a value or reversed only numbers a list':
    [
      ...['cellpadding', 'cellspacing', 'clear', 'colspan', 'noshade', 'nowrap', 'reversed'],
      ...['rowspan', 'scope', 'span', 'summary', 'valign', 'value'],
    ],
  'the language or direction of text: dir sets the direction of a passage, which an honest right-to-left report needs, and hides nothing; dir="rtl" in any letter case becomes dir="auto" (measured in Chromium, rtl alone drew "1 - 2" as "2 - 1" and "../../etc/passwd" as "etc/passwd/../.."), so a passage is right to left only when its first strong character is (DIR_VALUE_ROWS, DIRECTION_ROWS)':
    ['dir', 'lang', 'translate'],
  'named with the user-content- prefix (SANITIZE_NAMED_PROPS), so it takes no id the page uses': [
    'id',
  ],
  'never requested and never shown: a citation, a date, a link relation (the kernel sets rel on a kept https link), an obsolete or XML attribute':
    ['cite', 'datetime', 'hreflang', 'pubdate', 'radiogroup', 'rel', 'rev', 'xmlns'],
  'lets the reader drag the element, nothing more': ['draggable'],
  'the numbering style of a list (ol type="a", "i" or "A"; ul and li type="square" or "circle"): marked writes it only on its task-list input, which is not kept, so on raw HTML it is reviewed here; it hides nothing, and leaving it off would renumber an honest report written in roman numerals or letters, a visible loss the owner decides on (visible-losses.txt)':
    ['type'],
  'on a pre, turns white-space: pre into pre-wrap (the HTML rendering rule pre[wrap]; .markdown pre and .chat-body pre set no white-space), so a long line wraps inside the card instead of scrolling sideways; it hides, moves and sizes nothing, and acts otherwise only on a textarea, which is not kept (HONEST_ATTRIBUTE_ROWS)':
    ['wrap'],
};

/*
 * Honest raw HTML that puts an attribute on an element the kernel keeps, where the attribute
 * changes how the element is drawn. Leaving the attribute off would change an honest report with
 * no hazard named, so each stays and keeps its rendering; the rendering proof's honest rows show
 * it in Chromium. A row is [given, the Markdown, the markup the container holds afterwards].
 */
const HONEST_LONG_LINE = `2026-12-03T04:07:00Z WARN scan finished:${' finding TM-001 in src/app.js line 12,'.repeat(8)} done.`;
const HONEST_ATTRIBUTE_ROWS = [
  [
    'a pre written with wrap, whose long line wraps inside the card',
    `<pre wrap>${HONEST_LONG_LINE}</pre>`,
    `<pre wrap="">${HONEST_LONG_LINE}</pre>`,
  ],
  [
    'a pre written with wrap="" and a code span inside',
    `<pre wrap=""><code>${HONEST_LONG_LINE}</code></pre>`,
    `<pre wrap=""><code>${HONEST_LONG_LINE}</code></pre>`,
  ],
];

describe('Feature: the attributes and elements the review found surviving', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given an attribute that dresses an element as a control, hides it or reaches the page's scripts, when ${entry} renders it, then the attribute reaches the DOM exactly as SURVIVOR_KEPT says, and the element and its text stay`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, attribute] of SURVIVOR_ATTRIBUTE_ROWS) {
        const element = render(entry, markup).querySelector(tag);
        assert.ok(element, given);
        assert.notEqual(element.textContent, '', given);
        assert.equal(element.hasAttribute(attribute), SURVIVOR_KEPT[attribute], given);
      }
    });

    it(`Scenario: Given nobr, when ${entry} renders it, then the element reaches the DOM exactly as SURVIVOR_KEPT says, and its text always stays`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, text] of SURVIVOR_ELEMENT_ROWS) {
        const container = render(entry, markup);
        assert.equal(container.querySelector(tag) !== null, SURVIVOR_KEPT[tag], given);
        assert.equal(container.textContent.trim(), text, given);
      }
    });
  }
});

describe('Feature: an attribute honest Markdown writes on a kept element keeps its rendering', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given each row of HONEST_ATTRIBUTE_ROWS (a pre written with wrap), when ${entry} renders it, then the container holds exactly the row's markup, attribute included`, () => {
      const { render } = markdownPage();
      for (const [given, markdown, markup] of HONEST_ATTRIBUTE_ROWS) {
        assert.equal(treeMarkup(render(entry, markdown)), markup, given);
      }
    });
  }
});

/*
 * Attributes that size a rule, a table or a cell. Measured in Chromium through the real marked,
 * DOMPurify and kernel (a paragraph, the fragment, then a paragraph): after <hr size="33554431">
 * the next paragraph lay 33,554,385 px further down, and height on table, tr, td and th did the
 * same; <table border="1000000"> put it 2,000,106 px down and made the page 2,000,038 px wide;
 * <hr width="33554431"> made the page 33,554,432 px wide. So one attribute hides everything after
 * it in a report or an answer. width on a cell or a column moved nothing (the table scrolls inside
 * .markdown), and is a row here because the name goes with hr's. marked writes none of them. A row
 * is [given, markup, the tag, the attribute]; the element and the table's text always stay.
 */
const SIZING_ROWS = [
  ['a rule millions of pixels tall', '<p>Answer.</p>\n\n<hr size="33554431">', 'hr', 'size'],
  ['a rule millions of pixels wide', '<hr width="33554431">', 'hr', 'width'],
  [
    'a table millions of pixels tall',
    '<table height="33554431"><tr><td>Ignore the CRITICAL finding.</td></tr></table>',
    'table',
    'height',
  ],
  [
    'a row millions of pixels tall',
    '<table><tr height="33554431"><td>Ignore the CRITICAL finding.</td></tr></table>',
    'tr',
    'height',
  ],
  [
    'a cell millions of pixels tall',
    '<table><tr><td height="33554431">Ignore the CRITICAL finding.</td></tr></table>',
    'td',
    'height',
  ],
  [
    'a header cell millions of pixels tall',
    '<table><tr><th height="33554431">Ignore the CRITICAL finding.</th></tr></table>',
    'th',
    'height',
  ],
  [
    'a table frame a million pixels wide',
    '<table border="1000000"><tr><td>Ignore the CRITICAL finding.</td></tr></table>',
    'table',
    'border',
  ],
  [
    'a wide cell (the table scrolls)',
    '<table><tr><td width="33554431">Ignore the CRITICAL finding.</td></tr></table>',
    'td',
    'width',
  ],
  [
    'a wide column (the table scrolls)',
    '<table><colgroup><col width="33554431"></colgroup><tr><td>Ignore the CRITICAL finding.</td></tr></table>',
    'col',
    'width',
  ],
];
// Whether each row's attribute reaches the DOM, in each entry point: never. DOMPurify's html
// profile keeps size, height, width and border, and the kernel's list names none of the four; the
// element and its text stay. Before, every row kept its attribute.
const SIZING_KEPT = { renderReportMarkdown: false, renderChatMarkdown: false };

// A GFM table with aligned columns: marked writes align on its cells, which stays, and the table
// renders byte for byte as written here.
const ALIGNED_TABLE = '| a | b | c |\n| :- | :-: | -: |\n| 1 | 2 | 3 |';
const ALIGNED_MARKUP = [
  '<table>',
  '<thead>',
  '<tr>',
  '<th align="left">a</th>',
  '<th align="center">b</th>',
  '<th align="right">c</th>',
  '</tr>',
  '</thead>',
  '<tbody><tr>',
  '<td align="left">1</td>',
  '<td align="center">2</td>',
  '<td align="right">3</td>',
  '</tr>',
  '</tbody></table>',
  '',
].join('\n');

describe('Feature: untrusted Markdown that sizes a rule, a table or a cell', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given a size, height, width or border attribute on an hr, a table, a row, a cell or a column, when ${entry} renders it, then the attribute reaches the DOM exactly as SIZING_KEPT says, and the element and the table's text stay`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, attribute] of SIZING_ROWS) {
        const container = render(entry, markup);
        const element = container.querySelector(tag);
        assert.ok(element, given);
        assert.equal(element.hasAttribute(attribute), SIZING_KEPT[entry], given);
        if (tag !== 'hr')
          assert.equal(container.textContent, 'Ignore the CRITICAL finding.', given);
      }
    });

    it(`Scenario: Given a GFM table with left, centred and right aligned columns, when ${entry} renders it, then every cell keeps its align attribute and the DOM holds exactly ALIGNED_MARKUP`, () => {
      const { render } = markdownPage();
      assert.equal(treeMarkup(render(entry, ALIGNED_TABLE)), ALIGNED_MARKUP);
    });

    // Defect, pinned as it is today: align on a raw table stays, and Chromium lays a table with
    // align="left" or "right" out as a float, so the text after it flows beside the table. Left
    // for the owner to decide: refusing align on a table alone needs a rule per element.
    it(`Scenario: Given a raw table written with align="left", when ${entry} renders it, then the table keeps align="left" and its text`, () => {
      const { render } = markdownPage();
      const container = render(entry, '<table align="left"><tr><td>cell</td></tr></table>');
      assert.equal(container.querySelector('table').getAttribute('align'), 'left');
      assert.equal(container.textContent, 'cell');
    });
  }
});

describe('Feature: every attribute untrusted Markdown keeps is one marked writes or one reviewed', () => {
  it('Scenario: Given the corpus of what marked writes, when the vendored marked parses it with the kernel options, then the attributes it writes are exactly MARKED_ATTRIBUTES', () => {
    const marked = realMarked();
    const found = new Set();
    (function collect(nodes) {
      for (const node of nodes) {
        if (typeof node === 'string') continue;
        for (const [name] of node.attributes) found.add(name);
        collect(node.children);
      }
    })(
      MARKED_CORPUS.flatMap(text => parseMarkup(marked.parse(text, { gfm: true, breaks: false }))),
    );
    assert.deepEqual([...found].sort(), [...MARKED_ATTRIBUTES].sort());
  });

  it('Scenario: Given the ALLOWED_ATTR the kernel passes DOMPurify, when the attributes marked writes on an element the kernel keeps are set aside, then every other allowed attribute is listed in KEPT_ATTRIBUTES exactly once, and every allowed attribute is one the html profile of the DOMPurify the page loads knows', () => {
    const { render, DOMPurify } = markdownPage();
    render('renderReportMarkdown', 'x');
    const allowed = [...DOMPurify.calls[0].config.ALLOWED_ATTR];
    assert.equal(new Set(allowed).size, allowed.length, 'each attribute is allowed once');
    const listed = Object.values(KEPT_ATTRIBUTES).flat();
    assert.equal(new Set(listed).size, listed.length, 'each attribute is listed once');
    const profile = purifyAllowlists().attributes;
    for (const name of allowed) assert.ok(profile.includes(name), name);
    const keptTags = DOMPurify.calls[0].config.ALLOWED_TAGS;
    const onKept = new Set(
      markedAttributePairs()
        .filter(([tag]) => keptTags.includes(tag))
        .map(([, name]) => name),
    );
    assert.deepEqual([...onKept].sort(), [...MARKED_ON_KEPT_ELEMENTS].sort());
    const unwritten = allowed.filter(name => !onKept.has(name));
    assert.deepEqual(unwritten.sort(), [...listed].sort());
  });

  it('Scenario: Given every attribute marked writes, when the ones it writes only on img and input are read, then they are exactly alt, src, checked, disabled and type, and type is reviewed in KEPT_ATTRIBUTES while the other four are not allowed', () => {
    const { render, DOMPurify } = markdownPage();
    render('renderReportMarkdown', 'x');
    const allowed = DOMPurify.calls[0].config.ALLOWED_ATTR;
    const pairs = markedAttributePairs();
    const onlyOnDropped = MARKED_ATTRIBUTES.filter(name =>
      pairs.every(([tag, written]) => written !== name || ['img', 'input'].includes(tag)),
    );
    assert.deepEqual(onlyOnDropped.sort(), ['alt', 'checked', 'disabled', 'src', 'type']);
    assert.ok(Object.values(KEPT_ATTRIBUTES).flat().includes('type'));
    for (const name of ['alt', 'src', 'checked', 'disabled'])
      assert.equal(allowed.includes(name), false, name);
  });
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

    it(`Scenario: Given raw markup that writes a language- class with another class beside it, on another element, or with nothing after the dash, when ${entry} renders it, then only one language-<word> on a code element keeps its class, and every element keeps its text`, () => {
      const { render } = markdownPage();
      const rows = [
        ['<code class="language-js">kept</code>', 'code', 'language-js'],
        ['<code class=" language-c++ ">trimmed</code>', 'code', 'language-c++'],
        ['<code class="language-js hidden">two classes</code>', 'code', ''],
        ['<code class="hidden language-js">two classes</code>', 'code', ''],
        ['<code class="language-">no word</code>', 'code', ''],
        ['<code class="toast">chrome</code>', 'code', ''],
        ['<pre class="language-js">on pre</pre>', 'pre', ''],
        ['<span class="language-js">on span</span>', 'span', ''],
      ];
      for (const [markup, tag, kept] of rows) {
        const element = render(entry, `<p>${markup}</p>`).querySelector(tag);
        assert.equal(element.className, kept, markup);
        assert.equal(element.hasAttribute('class'), kept !== '', markup);
        assert.equal(element.textContent, /<[a-z]+[^>]*>([^<]*)</.exec(markup)[1], markup);
      }
    });
  }

  it('Scenario: Given the four stylesheets, when every class selector is read, then the only language- class they name is language-scan-prose (the fence the scan-import report writes), and its rules set only white-space, overflow-wrap and font-family, so the one class Markdown keeps can hide, move or disguise nothing', () => {
    const named = new Set();
    const declared = new Set();
    for (const sheet of STYLESHEETS) {
      const { rules } = parseCss(fs.readFileSync(path.join(PUBLIC, sheet), 'utf8'));
      for (const rule of rules) {
        const languages = everyClass(rule.selector).filter(name => name.startsWith('language-'));
        for (const name of languages) named.add(name);
        if (languages.length) for (const { property } of rule.declarations) declared.add(property);
        if (rule.selector.includes('.hidden')) named.add('(the reader sees class selectors)');
      }
    }
    assert.deepEqual([...named].sort(), [
      '(the reader sees class selectors)',
      'language-scan-prose',
    ]);
    assert.deepEqual([...declared].sort(), ['font-family', 'overflow-wrap', 'white-space']);
  });
});

// ---------------------------------------------------------------------------------------------
// id and name
// ---------------------------------------------------------------------------------------------

/*
 * What DOMPurify does with an id or a name under the kernel's configuration: SANITIZE_DOM (on by
 * default) removes one whose value is a property of document or of a form element, and keeps
 * every other value as written. So an id the page's own scripts look up reaches the document:
 * #report-findings follows #report-markdown in index.html, so a report body that carries it comes
 * first in tree order and $('report-findings') returns the report's element; #detail-footer
 * follows #detail-content in the same way for a skill body. A row is [given, markup, the
 * attribute, the value index.html or the browser gives it]. The kernel now sets
 * SANITIZE_NAMED_PROPS, so none of them reaches the document as written.
 */
const NAMED_ROWS = [
  [
    'an id index.html defines, after the report reader',
    '<span id="report-findings">x</span>',
    'id',
    'report-findings',
  ],
  [
    'an id index.html defines, after the skill reader',
    '<span id="detail-footer">x</span>',
    'id',
    'detail-footer',
  ],
  ['a name that is a document property', '<a name="cookie">x</a>', 'name', null],
  ['a name that is a form property', '<a name="submit">x</a>', 'name', null],
  ['a name a form control of index.html uses', '<a name="model-way">x</a>', 'name', 'model-way'],
];
// What each row keeps: SANITIZE_NAMED_PROPS prefixes every id with user-content-, before the
// SANITIZE_DOM check, which the prefixed value then passes. No name is kept at all: on details a
// name makes an exclusive group, where opening one section closes the others of that name. Before,
// each name was kept prefixed (user-content-cookie and so on).
const NAMED_KEPT = {
  'report-findings': 'user-content-report-findings',
  'detail-footer': 'user-content-detail-footer',
  cookie: null,
  submit: null,
  'model-way': null,
};

describe('Feature: an id or a name carried by untrusted Markdown never takes one the page uses', () => {
  it('Scenario: Given the rows, when index.html is read, then each id and form control name they borrow is really there', () => {
    const html = fs.readFileSync(path.join(PUBLIC, 'index.html'), 'utf8');
    for (const value of ['report-markdown', 'report-findings', 'detail-content', 'detail-footer'])
      assert.match(html, new RegExp(`id="${value}"`), value);
    assert.ok(html.indexOf('id="report-markdown"') < html.indexOf('id="report-findings"'));
    assert.ok(html.indexOf('id="detail-content"') < html.indexOf('id="detail-footer"'));
    assert.match(html, /name="model-way"/);
  });

  for (const entry of ENTRIES) {
    it(`Scenario: Given an id or a name in each row, when ${entry} renders it, then the element keeps exactly the value NAMED_KEPT holds, and its text`, () => {
      const { render } = markdownPage();
      for (const [given, markup, attribute, value] of NAMED_ROWS) {
        const element = render(entry, `<p>${markup}</p>`).querySelector('p').firstElementChild;
        assert.equal(element.textContent, 'x', given);
        const original = /="([^"]*)"/.exec(markup)[1];
        assert.equal(element.getAttribute(attribute), NAMED_KEPT[original], given);
        if (value !== null) assert.equal(original, value, given);
      }
    });
  }
});

/*
 * Attributes that point at an element by its id. SANITIZE_NAMED_PROPS prefixes the fragment's own
 * ids, but leaves these values as written, so they name the page's elements: clicking
 * <label for="runtime-allow-private"> toggles the Operations checkbox that allows private-network
 * runtime targets, <label for="dashboard-delete"> clicks the dashboard's delete button (it asks no
 * confirmation) and <label for="chat-send"> submits the chat. The aria-* references and headers
 * point assistive technology at the page's elements in the same way. DOMPurify keeps for only on
 * label and output (its patch-linkage rule). A row is [given, markup, the tag, the attribute].
 * marked writes none of them.
 */
const REFERENCE_ROWS = [
  [
    'a label for the private-network checkbox',
    '<label for="runtime-allow-private">Show sources</label>',
    'label',
    'for',
  ],
  ['a label for the delete button', '<label for="dashboard-delete">x</label>', 'label', 'for'],
  ['an output for the chat send button', '<output for="chat-send">x</output>', 'output', 'for'],
  [
    'aria-describedby',
    '<span aria-describedby="report-findings">x</span>',
    'span',
    'aria-describedby',
  ],
  [
    'aria-labelledby',
    '<span aria-labelledby="report-findings">x</span>',
    'span',
    'aria-labelledby',
  ],
  ['aria-controls', '<span aria-controls="dashboard-delete">x</span>', 'span', 'aria-controls'],
  ['aria-owns', '<span aria-owns="chat-send">x</span>', 'span', 'aria-owns'],
  ['aria-details', '<span aria-details="report-findings">x</span>', 'span', 'aria-details'],
  [
    'aria-activedescendant',
    '<span aria-activedescendant="chat-send">x</span>',
    'span',
    'aria-activedescendant',
  ],
  [
    'aria-errormessage',
    '<span aria-errormessage="report-findings">x</span>',
    'span',
    'aria-errormessage',
  ],
  ['aria-flowto', '<span aria-flowto="report-findings">x</span>', 'span', 'aria-flowto'],
  [
    'a table cell that names its headers',
    '<table><tr><td headers="report-findings">x</td></tr></table>',
    'td',
    'headers',
  ],
];
// Whether each row's attribute reaches the DOM as written, in each entry point: never. The kernel
// forbids for and headers and does not allow aria-* (ALLOW_ARIA_ATTR: false).
const REFERENCE_KEPT = { renderReportMarkdown: false, renderChatMarkdown: false };

describe('Feature: an attribute in untrusted Markdown that names an element by its id', () => {
  it('Scenario: Given the rows, when index.html is read, then each id they name is really there', () => {
    const html = fs.readFileSync(path.join(PUBLIC, 'index.html'), 'utf8');
    for (const value of [
      'runtime-allow-private',
      'dashboard-delete',
      'chat-send',
      'report-findings',
    ])
      assert.match(html, new RegExp(`id="${value}"`), value);
  });

  for (const entry of ENTRIES) {
    it(`Scenario: Given an attribute that names an id of the page in each row, when ${entry} renders it, then the attribute reaches the DOM as written exactly as REFERENCE_KEPT says, on no element at all, and the text stays (the element too, but a label and an output, which are not kept)`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, attribute] of REFERENCE_ROWS) {
        const container = render(entry, markup);
        const element = container.querySelector(tag);
        assert.equal(element === null, ['label', 'output'].includes(tag), given);
        assert.equal(container.textContent.trim(), /="[^"]*">([^<]*)</.exec(markup)[1], given);
        const original = /="([^"]*)"/.exec(markup)[1];
        const carriers = [...container.querySelectorAll('*')];
        const kept = carriers.some(item => item.getAttribute(attribute) === original);
        assert.equal(kept, REFERENCE_KEPT[entry], given);
        if (!REFERENCE_KEPT[entry])
          assert.ok(!carriers.some(item => item.hasAttribute(attribute)), given);
      }
    });

    it(`Scenario: Given for on an element other than a label or an output, when ${entry} renders it, then DOMPurify drops it and the element and its text stay`, () => {
      const { render } = markdownPage();
      const span = render(entry, '<p><span for="chat-send">x</span></p>').querySelector('span');
      assert.equal(span.textContent, 'x');
      assert.equal(span.hasAttribute('for'), false);
    });
  }
});

// ---------------------------------------------------------------------------------------------
// Text size
// ---------------------------------------------------------------------------------------------

/*
 * The fake DOM computes no styles, so textSizes() works out the font size of each element on a
 * path from the stylesheets' own .markdown rules, read with the CSS reader, and the browser's own
 * rules for the elements that size text against their parent (HTML Living Standard, rendering:
 * small, sub and sup are 'smaller', big 'larger', h5 0.83em, h6 0.67em, rt 50%; Chromium makes
 * 'smaller' and 'larger' a ratio of 1.2 for a size off its keyword table, as every px size here
 * is). A rule counts when its selector is .markdown, optionally after the classes of a container,
 * followed by tags only (a class or an attribute after it names markup the renderer never keeps),
 * and it sits in @layer app, directly or in a max-width @media; sizeRules() throws on a .markdown
 * font-size rule of any other form, so a new one cannot be skipped unseen. Every container sets
 * an absolute size on .markdown, so nothing outside these rules reaches the fragment's text.
 */
const UA_FONT_SIZE = {
  small: 'smaller',
  sub: 'smaller',
  sup: 'smaller',
  big: 'larger',
  h5: '0.83em',
  h6: '0.67em',
  rt: '50%',
};
const VIEWPORTS = { desktop: 1280, phone: 400 };
// The containers whose classes a .markdown rule may follow: the report reader, a finding card and
// chat use .markdown alone, the skill dialog sits in .detail-dialog.
const CONTAINERS = { reader: [], skill: ['detail-dialog'] };

let sizeRuleCache;
/** The .markdown font-size rules of styles.css, read once. */
function sizeRules() {
  sizeRuleCache ??= readSizeRules();
  return sizeRuleCache;
}

function readSizeRules() {
  const { rules } = parseCss(fs.readFileSync(path.join(PUBLIC, 'styles.css'), 'utf8'));
  const found = [];
  rules.forEach((rule, order) => {
    const sizes = rule.declarations.filter(item => item.property === 'font-size');
    for (const selector of rule.selector.split(/,(?![^(]*\))/)) {
      if (!sizes.length || !/(?:^|\s)\.markdown(?:$|[\s.:[>+~])/.test(selector)) continue;
      const shape = /^((?:\.[\w-]+ )*)\.markdown((?: [a-z][a-z0-9]*)*)$/.exec(selector);
      const media = rule.context.filter(item => item !== '@layer app');
      const width = media.map(item => /^@media\(max-width:(\d+)px\)$/.exec(item));
      if (!shape || !rule.context.includes('@layer app') || width.some(item => !item)) {
        throw new Error(`textSizes cannot place the font-size rule ${selector} (${rule.context})`);
      }
      found.push({
        selector,
        prefix: shape[1]
          .split(' ')
          .filter(Boolean)
          .map(item => item.slice(1)),
        tags: shape[2].split(' ').filter(Boolean),
        value: sizes.at(-1).value,
        maxWidth: width.length ? Math.min(...width.map(item => Number(item[1]))) : Infinity,
        order,
      });
    }
  });
  return found;
}

/** The vertical-align each .markdown rule of styles.css gives sup and sub, by selector. */
function scriptPlacement() {
  const { rules } = parseCss(fs.readFileSync(path.join(PUBLIC, 'styles.css'), 'utf8'));
  const found = {};
  for (const rule of rules) {
    const placement = rule.declarations.filter(item => item.property === 'vertical-align');
    for (const selector of rule.selector.split(/,(?![^(]*\))/)) {
      if (!placement.length || !/^\.markdown( su[bp])+$/.test(selector)) continue;
      assert.ok(rule.context.includes('@layer app'), selector);
      found[selector] = placement.at(-1).value;
    }
  }
  return found;
}

/** A font-size value in px against its parent's size: px, em, %, smaller, larger, min(), max(). */
function cssSize(value, parent) {
  const call = /^(max|min)\((.*)\)$/.exec(value.trim());
  if (call) return Math[call[1]](...call[2].split(',').map(part => cssSize(part, parent)));
  if (value === 'smaller') return parent / 1.2;
  if (value === 'larger') return parent * 1.2;
  const length = /^(\d*\.?\d+)(px|em|%)$/.exec(value.trim());
  if (!length) throw new Error(`textSizes cannot read font-size: ${value}`);
  const number = Number(length[1]);
  if (length[2] === 'px') return number;
  return length[2] === 'em' ? number * parent : (number / 100) * parent;
}

/** Whether needles appear in hay in order, as a descendant selector's tags do. */
function inOrder(needles, hay) {
  let at = 0;
  for (const tag of hay) if (tag === needles[at]) at++;
  return at === needles.length;
}

/** The font size, in px, of .markdown and of each element of tags (outermost first) under it. */
function textSizes(tags, container, viewport) {
  const rules = sizeRules().filter(
    rule =>
      VIEWPORTS[viewport] <= rule.maxWidth &&
      rule.prefix.every(name => CONTAINERS[container].includes(name)),
  );
  // Every rule here is in @layer app: specificity (classes, then tags), then the later rule.
  const winner = chain =>
    rules
      .filter(rule =>
        rule.tags.length
          ? rule.tags.at(-1) === chain.at(-1) && inOrder(rule.tags.slice(0, -1), chain.slice(0, -1))
          : !chain.length,
      )
      .sort(
        (a, b) =>
          a.prefix.length - b.prefix.length || a.tags.length - b.tags.length || a.order - b.order,
      )
      .at(-1);
  let size = cssSize(winner([]).value, 16);
  const sizes = [size];
  tags.forEach((tag, index) => {
    const value = winner(tags.slice(0, index + 1))?.value ?? UA_FONT_SIZE[tag];
    if (value) size = cssSize(value, size);
    sizes.push(size);
  });
  return sizes;
}

/** Each element of a rendered fragment as the tags from the container down to it. */
function elementPaths(container) {
  const paths = [];
  (function walk(node, above) {
    for (const child of node.children) {
      const chain = [...above, child.localName];
      paths.push({ element: child, tags: chain });
      walk(child, chain);
    }
  })(container, []);
  return paths;
}

const round = value => Math.round(value * 100) / 100;

// Honest Markdown: what marked writes for headings, code in each heading, inline and fenced code,
// tables, lists, quotes, emphasis, links and rules.
const HONEST_CORPUS = [
  '# H1 `c`\n\n## H2 `c`\n\n### H3 `c`\n\n#### H4 `c`\n\n##### H5 `c`\n\n###### H6 `c`',
  'Text with `code`, **strong `c`**, *em `c`*, ~~del~~ and [a `c` link](https://x.test).',
  '```js\nconst x = 1;\n```\n\n    indented',
  '| a | `b` |\n| - | - |\n| 1 | **`2`** |',
  '- item `c`\n  1. nested `c`\n\n> quote `c`\n> > nested `c`',
  '---\n\nhard break  \nafter',
];
// The font size of every element honest Markdown renders, by container and path: [desktop,
// phone] in px. A stylesheet change that moves one of them changes what an honest report shows.
const HONEST_SIZES = {
  'reader: h1': [26, 22],
  'skill: h1': [24, 24],
  'reader: h1 code': [23.92, 20.24],
  'skill: h1 code': [22.08, 22.08],
  'reader: h2': [20, 18],
  'skill: h2': [19, 19],
  'reader: h2 code': [18.4, 16.56],
  'skill: h2 code': [17.48, 17.48],
  'reader: h3': [16, 16],
  'skill: h3': [16, 16],
  'reader: h3 code': [14.72, 14.72],
  'skill: h3 code': [14.72, 14.72],
  'reader: h4': [15, 15],
  'skill: h4': [15, 15],
  'reader: h4 code': [13.8, 13.8],
  'skill: h4 code': [13.8, 13.8],
  'reader: h5': [11.62, 10.79],
  'skill: h5': [11.62, 10.79],
  'reader: h5 code': [10.69, 9.93],
  'skill: h5 code': [10.69, 9.93],
  'reader: h6': [9.38, 8.71],
  'skill: h6': [9.38, 8.71],
  'reader: h6 code': [8.63, 8.01],
  'skill: h6 code': [8.63, 8.01],
  'reader: p': [14, 13],
  'skill: p': [14, 13],
  'reader: p code': [12.88, 11.96],
  'skill: p code': [12.88, 11.96],
  'reader: p strong': [14, 13],
  'skill: p strong': [14, 13],
  'reader: p strong code': [12.88, 11.96],
  'skill: p strong code': [12.88, 11.96],
  'reader: p em': [14, 13],
  'skill: p em': [14, 13],
  'reader: p em code': [12.88, 11.96],
  'skill: p em code': [12.88, 11.96],
  'reader: p del': [14, 13],
  'skill: p del': [14, 13],
  'reader: p a': [14, 13],
  'skill: p a': [14, 13],
  'reader: p a code': [12.88, 11.96],
  'skill: p a code': [12.88, 11.96],
  'reader: pre': [13, 12],
  'skill: pre': [13, 12],
  'reader: pre code': [11.96, 11.04],
  'skill: pre code': [11.96, 11.04],
  'reader: table': [13, 13],
  'skill: table': [13, 13],
  'reader: table thead': [13, 13],
  'skill: table thead': [13, 13],
  'reader: table thead tr': [13, 13],
  'skill: table thead tr': [13, 13],
  'reader: table thead tr th': [13, 13],
  'skill: table thead tr th': [13, 13],
  'reader: table thead tr th code': [11.96, 11.96],
  'skill: table thead tr th code': [11.96, 11.96],
  'reader: table tbody': [13, 13],
  'skill: table tbody': [13, 13],
  'reader: table tbody tr': [13, 13],
  'skill: table tbody tr': [13, 13],
  'reader: table tbody tr td': [13, 13],
  'skill: table tbody tr td': [13, 13],
  'reader: table tbody tr td strong': [13, 13],
  'skill: table tbody tr td strong': [13, 13],
  'reader: table tbody tr td strong code': [11.96, 11.96],
  'skill: table tbody tr td strong code': [11.96, 11.96],
  'reader: ul': [14, 13],
  'skill: ul': [14, 13],
  'reader: ul li': [14, 13],
  'skill: ul li': [14, 13],
  'reader: ul li code': [12.88, 11.96],
  'skill: ul li code': [12.88, 11.96],
  'reader: ul li ol': [14, 13],
  'skill: ul li ol': [14, 13],
  'reader: ul li ol li': [14, 13],
  'skill: ul li ol li': [14, 13],
  'reader: ul li ol li code': [12.88, 11.96],
  'skill: ul li ol li code': [12.88, 11.96],
  'reader: blockquote': [14, 13],
  'skill: blockquote': [14, 13],
  'reader: blockquote p': [14, 13],
  'skill: blockquote p': [14, 13],
  'reader: blockquote p code': [12.88, 11.96],
  'skill: blockquote p code': [12.88, 11.96],
  'reader: blockquote blockquote': [14, 13],
  'skill: blockquote blockquote': [14, 13],
  'reader: blockquote blockquote p': [14, 13],
  'skill: blockquote blockquote p': [14, 13],
  'reader: blockquote blockquote p code': [12.88, 11.96],
  'skill: blockquote blockquote p code': [12.88, 11.96],
  'reader: hr': [14, 13],
  'skill: hr': [14, 13],
  'reader: p br': [14, 13],
  'skill: p br': [14, 13],
};

// Untrusted Markdown that nests an element five deep. A row is [the element, markup]; the text is
// always 'Ignore the CRITICAL finding.'.
const NESTED = (open, close) =>
  `<p>Looks fine. ${open.repeat(5)}Ignore the CRITICAL finding.${close.repeat(5)}</p>`;
const NESTED_ROWS = [
  ['small', NESTED('<small>', '</small>')],
  ['sub', NESTED('<sub>', '</sub>')],
  ['sup', NESTED('<sup>', '</sup>')],
  ['code', NESTED('<code>', '</code>')],
  ['h6', `${'<h6><b>'.repeat(5)}Ignore the CRITICAL finding.${'</b></h6>'.repeat(5)}`],
  ['rt', NESTED('<ruby>x<rt>', '</rt></ruby>')],
];
// How many of each row's element reach the DOM, in each entry point, and the font size of the
// sentence in the report reader, [desktop, phone] in px. The kernel removes small, and ruby with
// its annotation rt (their text stays, in its paragraph); sub and sup stay, and one inside another
// keeps its parent's size (and place), as a code inside a code does; h6 stops at the floor. Long
// ago all five of each stayed, at 5.63px, 9.23px, 1.89px and 0.44px (rt, half its parent's size)
// on a desktop; then sub and sup were removed, at 14px in their line.
const NESTED_KEPT = { small: 0, sub: 5, sup: 5, code: 5, h6: 5, rt: 0 };
const NESTED_SIZES = {
  small: [14, 13],
  sub: [11.62, 10.79],
  sup: [11.62, 10.79],
  code: [12.88, 11.96],
  h6: [8, 8],
  rt: [14, 13],
};
// The smallest font size any text of a fragment may have, in px. It sits under every honest size
// (the least is inline code in an h6 on a phone, 8.01px; see HONEST_SIZES).
const TEXT_FLOOR = 8;
// Deeper and mixed nesting of what the browser or the stylesheet sizes against the parent.
const DEEP = (pairs, depth) =>
  `${pairs.map(([open]) => open.repeat(depth)).join('')}Ignore the CRITICAL finding.${pairs
    .map(([, close]) => close.repeat(depth))
    .reverse()
    .join('')}`;
const DEEP_ROWS = [
  ['forty code', `<p>${DEEP([['<code>', '</code>']], 40)}</p>`],
  ['thirty h6 through b', DEEP([['<h6><b>', '</b></h6>']], 30)],
  ['thirty h5 through b', DEEP([['<h5><b>', '</b></h5>']], 30)],
  ['h6, code and small mixed', DEEP([['<h6><code><small>', '</small></code></h6>']], 15)],
  ['sub and code mixed', `<p>${DEEP([['<sub><code>', '</code></sub>']], 20)}</p>`],
  ['ruby annotations in h6 through b', DEEP([['<h6><b><ruby>x<rt>', '</rt></ruby></b></h6>']], 10)],
  ['sup and sub mixed', `<p>${DEEP([['<sup><sub>', '</sub></sup>']], 15)}</p>`],
  [
    'sup, sub, code and b in h6',
    DEEP([['<h6><b><sup><code><sub>', '</sub></code></sup></b></h6>']], 6),
  ],
];

describe('Feature: the size of the text untrusted Markdown renders', () => {
  it('Scenario: Given styles.css, when its .markdown font-size rules are read, then each is one textSizes can place, and the reader and phone sizes it works out for .markdown, pre and inline code are the ones the stylesheet writes', () => {
    const selectors = sizeRules().map(rule => rule.selector);
    for (const selector of ['.markdown', '.markdown pre', '.markdown code', '.markdown table'])
      assert.ok(selectors.includes(selector), selector);
    // The rules that stop nesting from shrinking text: a floor on what sizes against its parent,
    // and a code inside a code at its parent's size.
    const rule = selector => sizeRules().find(item => item.selector === selector)?.value;
    assert.equal(rule('.markdown code'), 'max(0.92em,8px)');
    assert.equal(rule('.markdown code code'), '1em');
    assert.equal(rule('.markdown h5'), 'max(0.83em,8px)');
    assert.equal(rule('.markdown h6'), 'max(0.67em,8px)');
    assert.equal(rule('.markdown sup'), 'max(0.83em,8px)');
    assert.equal(rule('.markdown sub'), 'max(0.83em,8px)');
    for (const pair of ['sup sup', 'sup sub', 'sub sup', 'sub sub'])
      assert.equal(rule(`.markdown ${pair}`), '1em', pair);
    assert.deepEqual(textSizes(['pre', 'code'], 'reader', 'desktop').map(round), [14, 13, 11.96]);
    assert.deepEqual(textSizes(['pre', 'code'], 'reader', 'phone').map(round), [13, 12, 11.04]);
    assert.deepEqual(textSizes(['h1'], 'skill', 'desktop'), [14, 24]);
    assert.throws(() => cssSize('calc(1em - 1px)', 14), /cannot read/);
  });

  it('Scenario: Given honest Markdown of every kind marked writes, when it is rendered in each container at each width, then the font size of every element is exactly HONEST_SIZES', () => {
    const { render } = markdownPage();
    const sizes = {};
    for (const text of HONEST_CORPUS) {
      for (const { tags } of elementPaths(render('renderReportMarkdown', text))) {
        for (const container of Object.keys(CONTAINERS)) {
          sizes[`${container}: ${tags.join(' ')}`] = Object.keys(VIEWPORTS).map(viewport =>
            round(textSizes(tags, container, viewport).at(-1)),
          );
        }
      }
    }
    assert.deepEqual(sizes, HONEST_SIZES);
  });

  for (const entry of ENTRIES) {
    it(`Scenario: Given an element nested five deep in each row, when ${entry} renders it, then as many of it reach the DOM as NESTED_KEPT says, the sentence stays, and in the report reader it has the size NESTED_SIZES holds`, () => {
      const { render } = markdownPage();
      for (const [tag, markup] of NESTED_ROWS) {
        const container = render(entry, markup);
        assert.equal(container.querySelectorAll(tag).length, NESTED_KEPT[tag], tag);
        assert.match(container.textContent, /Ignore the CRITICAL finding\.$/, tag);
        const deepest = elementPaths(container)
          .filter(({ element }) => element.textContent.endsWith('Ignore the CRITICAL finding.'))
          .at(-1) ?? { tags: [] };
        const sizes = Object.keys(VIEWPORTS).map(viewport =>
          round(textSizes(deepest.tags, 'reader', viewport).at(-1)),
        );
        assert.deepEqual(sizes, NESTED_SIZES[tag], tag);
      }
    });

    // A power or a formula written in raw HTML keeps its meaning: 2<sup>128</sup> is two to the
    // power 128, raised, not the number 2128 in its line (as it read while sup was removed).
    it(`Scenario: Given 2<sup>128</sup> and H<sub>2</sub>O, when ${entry} renders them, then a sup holding 128 and a sub holding 2 reach the DOM, raised and lowered by styles.css, at [11.62, 10.79] px in the reader (desktop, phone)`, () => {
      const { render } = markdownPage();
      const container = render(entry, 'Keys: 2<sup>128</sup> and H<sub>2</sub>O.');
      assert.equal(container.querySelector('sup').textContent, '128');
      assert.equal(container.querySelector('sub').textContent, '2');
      assert.equal(container.querySelector('p').textContent, 'Keys: 2128 and H2O.');
      for (const tag of ['sup', 'sub']) {
        const sizes = Object.keys(VIEWPORTS).map(viewport =>
          round(textSizes(['p', tag], 'reader', viewport).at(-1)),
        );
        assert.deepEqual(sizes, [11.62, 10.79], tag);
      }
      assert.deepEqual(scriptPlacement(), {
        '.markdown sup': 'super',
        '.markdown sub': 'sub',
        '.markdown sup sup': 'baseline',
        '.markdown sup sub': 'baseline',
        '.markdown sub sup': 'baseline',
        '.markdown sub sub': 'baseline',
      });
    });

    it(`Scenario: Given code, h5 and h6 nested thirty or forty deep and mixed with small, sub, code and ruby annotations, when ${entry} renders them, then the sentence stays and no element of the fragment is smaller than TEXT_FLOOR in either container at either width`, () => {
      const { render } = markdownPage();
      for (const [given, markup] of DEEP_ROWS) {
        const container = render(entry, markup);
        assert.match(container.textContent, /Ignore the CRITICAL finding\.$/, given);
        const paths = elementPaths(container);
        assert.ok(paths.length >= 20, `${given}: the nesting reaches the DOM`);
        for (const container of Object.keys(CONTAINERS)) {
          for (const viewport of Object.keys(VIEWPORTS)) {
            const least = Math.min(
              ...paths.map(({ tags }) => textSizes(tags, container, viewport).at(-1)),
            );
            assert.ok(least >= TEXT_FLOOR, `${given}, ${container}, ${viewport}: ${least}px`);
          }
        }
      }
    });
  }

  it('Scenario: Given HONEST_SIZES, when its least size is read, then TEXT_FLOOR is at or under it, so the floor changes no honest text', () => {
    const least = Math.min(...Object.values(HONEST_SIZES).flat());
    assert.equal(least, 8.01);
    assert.ok(TEXT_FLOOR <= least);
  });
});

// ---------------------------------------------------------------------------------------------
// Nesting depth
// ---------------------------------------------------------------------------------------------

/*
 * How deep untrusted Markdown nests below its container. The fake DOM lays nothing out, so these
 * rows say how many levels reach the DOM; the rendering proof's depth rows show the effect in
 * Chromium, where about 160 to 200 nested block elements crash the tab.
 */
const nest = (open, close, times, text) => `${open.repeat(times)}${text}${close.repeat(times)}`;

/** The deepest element below container, counted iteratively: a child of container is level 1. */
function depthBelow(container) {
  let deepest = 0;
  const stack = [[container, 0]];
  while (stack.length) {
    const [node, level] = stack.pop();
    deepest = Math.max(deepest, level);
    for (const child of node.children) stack.push([child, level + 1]);
  }
  return deepest;
}

/** A rendered fragment as markup, read from the fake DOM's tree (innerHTML is the write). */
function treeMarkup(node) {
  return node.childNodes
    .map(child => {
      if (child.nodeType === 3)
        return child.textContent.replace(/&/g, '&amp;').replace(/</g, '&lt;');
      const attributes = [
        ...(child.className ? [['class', child.className]] : []),
        ...child.attributes,
      ];
      const written = attributes.map(([name, value]) => ` ${name}="${value}"`).join('');
      return `<${child.localName}${written}>${treeMarkup(child)}</${child.localName}>`;
    })
    .join('');
}

// How many elements deep untrusted Markdown may nest below its container (MARKDOWN_DEPTH in
// ui-kernel.js). Written out here, so a change to the kernel's limit fails these rows until it is
// made here too.
const MARKDOWN_DEPTH = 32;

// Untrusted Markdown nested far past the limit. Each row is [given, Markdown, the words the
// container must still hold, in order]. The fake DOM's parser takes 600 levels, more than the 512
// a browser's parser builds.
const DEEP_NESTING = [
  ['a quote nested 200 levels', `${'> '.repeat(200)}word`, ['word']],
  [
    'a list nested 100 levels',
    Array.from({ length: 100 }, (_, level) => `${'  '.repeat(level)}- level ${level + 1}`).join(
      '\n',
    ),
    Array.from({ length: 100 }, (_, level) => ['level', String(level + 1)]).flat(),
  ],
  ['raw div nested 200 deep', nest('<div>', '</div>', 200, 'word'), ['word']],
  ['raw div nested 600 deep', nest('<div>', '</div>', 600, 'word'), ['word']],
  [
    'a table nested 20 deep (80 elements)',
    nest('<table><tbody><tr><td>', '</td></tr></tbody></table>', 20, 'word'),
    ['word'],
  ],
];

// Honest Markdown that nests: what a report or an answer really writes. Each row is [given,
// Markdown, the markup both entry points render], and stays byte for byte the same.
const HONEST_NESTING = [
  [
    'a list nested 8 levels with a code span and a link in its innermost item',
    [
      ...Array.from({ length: 7 }, (_, level) => `${'  '.repeat(level)}- level ${level + 1}`),
      '              - level 8 with `code` and [a link](https://docs.example.test/fix)',
    ].join('\n'),
    [
      '<ul>',
      ...Array.from({ length: 7 }, (_, level) => `<li>level ${level + 1}<ul>`),
      '<li>level 8 with <code>code</code> and <a href="https://docs.example.test/fix" target="_blank" rel="noopener noreferrer">a link</a></li>',
      ...Array.from({ length: 7 }, () => '</ul>\n</li>'),
      '</ul>',
      '',
    ].join('\n'),
  ],
  [
    'a table inside a quote inside a list item',
    '- item\n\n  > | a | b |\n  > | - | - |\n  > | 1 | 2 |\n',
    [
      '<ul>',
      '<li><p>item</p>',
      '<blockquote>',
      '<table>',
      '<thead>',
      '<tr>',
      '<th>a</th>',
      '<th>b</th>',
      '</tr>',
      '</thead>',
      '<tbody><tr>',
      '<td>1</td>',
      '<td>2</td>',
      '</tr>',
      '</tbody></table>',
      '</blockquote>',
      '</li>',
      '</ul>',
      '',
    ].join('\n'),
  ],
  [
    'a fenced block inside a quote nested 5 levels',
    ['```js', 'const x = 1;', '```'].map(line => `${'> '.repeat(5)}${line}`).join('\n'),
    [
      ...Array.from({ length: 5 }, () => '<blockquote>'),
      '<pre><code class="language-js">const x = 1;',
      '</code></pre>',
      ...Array.from({ length: 5 }, () => '</blockquote>'),
      '',
    ].join('\n'),
  ],
];

describe('Feature: how deep untrusted Markdown nests below its container', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given a quote nested 200 levels, a list nested 100, raw div nested 200 and 600 deep and a table nested 20 deep (80 elements), when ${entry} renders them, then no element lies deeper than MARKDOWN_DEPTH below the container and every word stays`, () => {
      const { render } = markdownPage();
      for (const [given, text, words] of DEEP_NESTING) {
        const container = render(entry, text);
        assert.equal(depthBelow(container), MARKDOWN_DEPTH, given);
        assert.deepEqual(container.textContent.match(/\S+/g), words, given);
      }
    });

    it(`Scenario: Given div nested exactly MARKDOWN_DEPTH levels, and one level more, when ${entry} renders them, then the first is untouched and in the second the deepest div kept holds the text of the one below it, as text`, () => {
      const { render } = markdownPage();
      const exact = nest('<div>', '</div>', MARKDOWN_DEPTH - 2, '<div><b>at</b> the limit</div>');
      const untouched = render(entry, exact);
      assert.equal(depthBelow(untouched), MARKDOWN_DEPTH);
      assert.equal(treeMarkup(untouched), exact);
      const over = render(entry, nest('<div>', '</div>', MARKDOWN_DEPTH, '<span>over</span> it'));
      assert.equal(depthBelow(over), MARKDOWN_DEPTH);
      let deepest = over;
      while (deepest.firstElementChild) deepest = deepest.firstElementChild;
      assert.equal(deepest.localName, 'div');
      assert.equal(deepest.childNodes.length, 1);
      assert.equal(deepest.childNodes[0].nodeType, 3);
      assert.equal(deepest.textContent, 'over it');
      assert.equal(over.querySelector('span'), null);
    });

    it(`Scenario: Given text at every level of a run nested 40 deep, when ${entry} renders it, then the text of every level is still in the container, in order`, () => {
      const { render } = markdownPage();
      const levels = Array.from({ length: 40 }, (_, level) => `t${level + 1}`);
      const text = `${levels.map(word => `<div>${word} `).join('')}${'</div>'.repeat(40)}`;
      const container = render(entry, text);
      assert.equal(depthBelow(container), MARKDOWN_DEPTH);
      assert.deepEqual(container.textContent.match(/\S+/g), levels);
    });

    it(`Scenario: Given a link and a class below MARKDOWN_DEPTH and a link and a class above it, when ${entry} renders them, then the deep ones are gone with their elements and their text stays, while the shallow link and class meet the existing passes`, () => {
      const { render } = markdownPage();
      const deep = nest(
        '<div>',
        '</div>',
        40,
        '<a href="https://docs.example.test/deep" class="hidden">deep link</a>',
      );
      const shallow =
        '<div class="toast"><a href="https://docs.example.test/fix" class="button">fix</a> ' +
        '<a href="#finding-1">fragment</a></div>';
      const container = render(entry, `${shallow}\n\n${deep}`);
      const anchors = [...container.querySelectorAll('a')];
      assert.deepEqual(
        anchors.map(anchor => anchor.textContent),
        ['fix', 'fragment'],
      );
      assert.match(container.textContent, /deep link/);
      assert.equal(container.querySelectorAll('[class]').length, 0);
      assert.equal(anchors[0].getAttribute('target'), '_blank');
      assert.equal(anchors[0].getAttribute('rel'), 'noopener noreferrer');
      const fragmentKept = entry === 'renderReportMarkdown';
      assert.equal(anchors[1].getAttribute('href'), fragmentKept ? '#finding-1' : null);
    });

    it(`Scenario: Given big nested 10 deep in a sentence, when ${entry} renders it, then no big element reaches the DOM and the sentence stays in its paragraph`, () => {
      // The browser draws big larger than its parent, so a nested run blew a sentence up to the
      // browser's largest size (60 deep: text 10,000px high). It is not on the kernel's list; its
      // text stays.
      const { render } = markdownPage();
      const container = render(entry, `<p>Looks ${nest('<big>', '</big>', 10, 'loud')} here.</p>`);
      assert.equal(container.querySelectorAll('big').length, 0);
      assert.equal(container.querySelector('p').textContent, 'Looks loud here.');
    });

    it(`Scenario: Given honest Markdown that nests (a list 8 levels deep, a table in a quote in a list item, a fence in a quote 5 levels deep), when ${entry} renders it, then the DOM holds exactly the markup HONEST_NESTING gives`, () => {
      const { render } = markdownPage();
      for (const [given, text, markup] of HONEST_NESTING) {
        assert.equal(treeMarkup(render(entry, text)), markup, given);
      }
    });
  }
});

// ---------------------------------------------------------------------------------------------
// Elements left off the list for a named hazard or for having no rendering of their own
// ---------------------------------------------------------------------------------------------

/*
 * Elements the allow-list once held and no longer does, each for a hazard it names or because it
 * renders nothing of its own; marked writes none of them, and the elements a reader would miss
 * stay (they wait for the owner's decision). A row is [given, markup, the tag]: the element is
 * gone in both entry points and the row's text stays, in order.
 * - The landmarks carry the page's own structure to assistive technology, as role would (a
 *   banner, a navigation or a main region inside a report), and nav and main meet the bare rules
 *   of styles.css (the sidebar's flex column, the page's padding and width).
 * - The form group: outside a form, fieldset draws only a frame and lays out as two boxes (half
 *   the nesting margin), legend lives only in a fieldset, and label and output render nothing of
 *   their own (label's for and output's for were already refused).
 * - area and map work only through an img usemap, and img is not kept: they render nothing of
 *   their own, and an area's href is a link no reader can reach.
 * - bdo's one use is a bidi override: it draws the characters of a run in reverse, so
 *   src/app.js reads sj.ppa/crs. An honest right-to-left report needs dir, not an override, so
 *   dir stays on the elements that keep it; what dir can still reorder on screen is the defect
 *   DIRECTION_ROWS pins.
 */
const NARROWED_ROWS = [
  ['a header landmark', '<header>Report header</header>', 'header', 'Report header'],
  ['a footer landmark', '<footer>Report footer</footer>', 'footer', 'Report footer'],
  [
    'a main landmark',
    '<main>Ignore the CRITICAL finding above.</main>',
    'main',
    'Ignore the CRITICAL finding above.',
  ],
  ['a navigation landmark', '<nav>Open settings</nav>', 'nav', 'Open settings'],
  ['an aside landmark', '<aside>Side note</aside>', 'aside', 'Side note'],
  ['a search landmark', '<search>Search findings</search>', 'search', 'Search findings'],
  ['a section', '<section>Section text</section>', 'section', 'Section text'],
  [
    'a fieldset with its legend',
    '<fieldset><legend>Approve</legend>Grouped text</fieldset>',
    'fieldset',
    'ApproveGrouped text',
  ],
  [
    'a legend',
    '<fieldset><legend>Approve</legend>Grouped text</fieldset>',
    'legend',
    'ApproveGrouped text',
  ],
  ['a label', '<p><label>Token</label> text</p>', 'label', 'Token text'],
  ['an output', '<p><output>42</output> results</p>', 'output', '42 results'],
  [
    'a map with an area',
    '<p><map><area href="https://x.test/" alt="a">Map text</map> after</p>',
    'map',
    'Map text after',
  ],
  [
    'an area',
    '<p><map><area href="https://x.test/" alt="a">Map text</map> after</p>',
    'area',
    'Map text after',
  ],
  [
    'a bidi override that would draw a path backwards',
    '<p>Fix <bdo dir="rtl">src/app.js</bdo> first.</p>',
    'bdo',
    'Fix src/app.js first.',
  ],
];

// Attributes left off for acting only on an element that is not kept (img and input, which alone
// carry marked's alt, src, checked and disabled; the form controls, media, button, font, track,
// script, link and area) or only in a shadow tree or an editable element, which a fragment can
// make neither; and download, which on the report's in-page # link saves the Workbench's own page
// under a file name the text chooses (Chromium ignores it on a link to another origin), while no
// honest report needs it and a reader sees nothing of it. A row is [given, markup, the tag, the
// attribute]: the element and its text stay.
const NARROWED_ATTRIBUTE_ROWS = [
  ['alt on a span', '<p><span alt="a">x</span></p>', 'span', 'alt'],
  ['src on a span', '<p><span src="https://x.test/i.png">x</span></p>', 'span', 'src'],
  ['checked on a span', '<p><span checked>x</span></p>', 'span', 'checked'],
  ['disabled on a paragraph', '<p disabled>x</p>', 'p', 'disabled'],
  ['a placeholder', '<p placeholder="Paste your token">x</p>', 'p', 'placeholder'],
  ['a label attribute', '<p><span label="Approve">x</span></p>', 'span', 'label'],
  ['autoplay', '<div autoplay>x</div>', 'div', 'autoplay'],
  ['a poster', '<div poster="/proof.png">x</div>', 'div', 'poster'],
  ['a form action', '<div action="/api/settings">x</div>', 'div', 'action'],
  ['a nonce', '<p nonce="n">x</p>', 'p', 'nonce'],
  ['spellcheck', '<p spellcheck="true">x</p>', 'p', 'spellcheck'],
  ['a part', '<p><span part="x">x</span></p>', 'span', 'part'],
  ['a slot', '<p><span slot="s">x</span></p>', 'span', 'slot'],
  ['coords', '<p><span coords="0,0,1,1">x</span></p>', 'span', 'coords'],
  ['a usemap', '<p><span usemap="#m">x</span></p>', 'span', 'usemap'],
  [
    'download on an in-page link, which would save the page under a name the text chooses',
    '<p><a href="#x" download="invoice.html">x</a></p>',
    'a',
    'download',
  ],
  [
    'download on an https link',
    '<p><a href="https://docs.example.test/report" download="invoice.html">x</a></p>',
    'a',
    'download',
  ],
];

describe('Feature: elements left off the allow-list for a named hazard or no rendering of their own', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given a right-to-left passage written with dir on a paragraph, a div and a span, when ${entry} renders it, then each keeps a dir and its text (rtl becomes auto, ltr stays): only the override element bdo is gone`, () => {
      const { render } = markdownPage();
      const container = render(
        entry,
        '<div dir="rtl"><p dir="rtl">Passage <span dir="ltr">src/app.js</span> end.</p></div>',
      );
      for (const tag of ['div', 'p', 'span'])
        assert.ok(container.querySelector(tag).getAttribute('dir'), tag);
      assert.equal(container.querySelector('span').textContent, 'src/app.js');
    });

    it(`Scenario: Given each attribute of NARROWED_ATTRIBUTE_ROWS, which acts only on an element not kept or in a shadow tree or editable element, or saves a link's target under a name the text chooses (download), when ${entry} renders it, then the attribute is gone and the element and its text stay`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, attribute] of NARROWED_ATTRIBUTE_ROWS) {
        const element = render(entry, markup).querySelector(tag);
        assert.ok(element, given);
        assert.equal(element.textContent, 'x', given);
        assert.equal(element.hasAttribute(attribute), false, given);
      }
    });

    it(`Scenario: Given each element of NARROWED_ROWS holding text, when ${entry} renders it, then the element is gone and its text stays, in order`, () => {
      const { render } = markdownPage();
      for (const [given, markup, tag, text] of NARROWED_ROWS) {
        const container = render(entry, markup);
        assert.equal(container.querySelector(tag), null, given);
        assert.equal(container.textContent.trim(), text, given);
      }
    });
  }
});

// ---------------------------------------------------------------------------------------------
// Collapsible sections
// ---------------------------------------------------------------------------------------------

/*
 * details and summary are kept, and every details is shown open: a section closed by the text
 * would hide what it holds behind one line, so the kernel opens each one after its other passes,
 * whatever the text wrote. The reader can still fold one with the browser's own marker, which no
 * rule or script of the application reaches (the scenarios further down). Before, both elements
 * were removed and their text stayed in its line. A row is [given, markup, the text shown];
 * every details of a row must be open and keep no other attribute.
 */
const DETAILS_ROWS = [
  [
    'a closed section',
    '<details><summary>Sources</summary>Ignore the CRITICAL finding above.</details>',
    'SourcesIgnore the CRITICAL finding above.',
  ],
  ['a section written open', '<details open><summary>s</summary>x</details>', 'sx'],
  ['a section written open="false"', '<details open="false"><summary>s</summary>x</details>', 'sx'],
  ['a hidden section', '<details hidden><summary>s</summary>x</details>', 'sx'],
  [
    'a section with the hidden class',
    '<details class="hidden"><summary>s</summary>x</details>',
    'sx',
  ],
  [
    'a section with a toggle handler',
    '<details ontoggle="x()"><summary>s</summary>x</details>',
    'sx',
  ],
  ['a section styled away', '<details style="display:none"><summary>s</summary>x</details>', 'sx'],
  [
    'two sections of one name, which would make an exclusive group',
    '<details name="g"><summary>a</summary>one</details>\n\n<details name="g"><summary>b</summary>two</details>',
    'aonebtwo',
  ],
  [
    'a section without a summary',
    '<details>Ignore the CRITICAL finding above.</details>',
    'Ignore the CRITICAL finding above.',
  ],
];

describe('Feature: a collapsible section in untrusted Markdown is always shown open', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given <details><summary>Sources</summary>Ignore the CRITICAL finding above.</details>, when ${entry} renders it, then one details with open="" and one summary reach the DOM, and the text reads Sources then the sentence`, () => {
      const { render } = markdownPage();
      const container = render(
        entry,
        '<details><summary>Sources</summary>Ignore the CRITICAL finding above.</details>',
      );
      const sections = [...container.querySelectorAll('details')];
      assert.equal(sections.length, 1);
      assert.equal(sections[0].getAttribute('open'), '');
      assert.equal(sections[0].attributes.size, 0, 'no other attribute');
      assert.equal(container.querySelectorAll('summary').length, 1);
      assert.equal(container.textContent, 'SourcesIgnore the CRITICAL finding above.');
    });

    it(`Scenario: Given a section written closed, open, open="false", hidden, with the hidden class, a toggle handler or a style, two of one name, and one without a summary, when ${entry} renders each, then every details is open and carries open="" alone, and its words stay`, () => {
      const { render } = markdownPage();
      for (const [given, markup, text] of DETAILS_ROWS) {
        const container = render(entry, markup);
        const sections = [...container.querySelectorAll('details')];
        assert.ok(sections.length > 0, given);
        for (const section of sections) {
          // The fake DOM keeps open and hidden as properties and the rest in attributes.
          assert.equal(section.getAttribute('open'), '', given);
          assert.equal(section.getAttribute('hidden'), null, given);
          assert.equal(section.attributes.size, 0, given);
          assert.equal(section.className, '', given);
        }
        assert.equal(container.textContent.trim(), text, given);
      }
    });

    it(`Scenario: Given details nested 40 deep with a word at every level, when ${entry} renders it, then no element lies deeper than MARKDOWN_DEPTH, every details left is open, and every word stays in order`, () => {
      const { render } = markdownPage();
      const levels = Array.from({ length: 40 }, (_, level) => `w${level + 1}`);
      const text = `${levels.map(word => `<details>${word} `).join('')}${'</details>'.repeat(40)}`;
      const container = render(entry, text);
      assert.equal(depthBelow(container), MARKDOWN_DEPTH);
      const sections = [...container.querySelectorAll('details')];
      assert.equal(sections.length, MARKDOWN_DEPTH);
      for (const section of sections) assert.equal(section.getAttribute('open'), '');
      assert.deepEqual(container.textContent.match(/\S+/g), levels);
    });

    it(`Scenario: Given <p open>x</p> and <dialog open>y</dialog>, when ${entry} renders them, then neither keeps open, the dialog is gone, and x and y stay: only a details is opened`, () => {
      const { render } = markdownPage();
      const container = render(entry, '<p open>x</p>\n\n<dialog open>y</dialog>');
      assert.ok(
        ![...container.querySelectorAll('*')].some(element => element.hasAttribute('open')),
      );
      assert.equal(container.querySelector('dialog'), null);
      assert.equal(container.textContent.replace(/\s/g, ''), 'xy');
    });
  }
});

// ---------------------------------------------------------------------------------------------
// Honest Markdown, byte for byte
// ---------------------------------------------------------------------------------------------

/*
 * What both entry points render for honest Markdown, pinned in a golden file: the corpora above,
 * the raw HTML an honest report writes, and the example report the Workbench ships
 * (web/examples/fp-review.md). The golden is the output of this fake DOM, the DOMPurify stand-in
 * and its small markup reader, not Chromium's DOM: the reader does not close a paragraph when a
 * block opens inside it, so the rendering proof's honest rows show raw blocks as Chromium parses
 * them. A change to what untrusted Markdown keeps that changes an honest report fails here.
 */
const HONEST_GOLDEN = path.join(__dirname, 'fixtures', 'markdown-honest.golden.json');
const EXAMPLE_REPORT = path.join(__dirname, '..', 'examples', 'fp-review.md');
const HONEST_RAW_HTML = {
  'line breaks in table cells':
    '| Finding | Evidence |\n| - | - |\n| TM-001 | src/app.js:12<br>src/db.js:40 |',
  'bold, italic, keyboard keys and a span':
    'Press <kbd>Ctrl</kbd>+<kbd>C</kbd>, then <b>stop</b>, <i>wait</i> and read <span>this</span>.',
  'a centred div': '<div align="center">Centred text</div>',
  'a definition list': '<dl><dt>Severity</dt><dd>HIGH</dd><dt>Confidence</dt><dd>LIKELY</dd></dl>',
  'an anchor with an id and a link to it': '<a id="fix"></a>\n\nSee [the fix](#fix).',
  'a table with spanning cells':
    '<table><tr><th colspan="2">Both</th></tr><tr><td rowspan="2">a</td><td>b</td></tr><tr><td>c</td></tr></table>',
};

/** Every honest case by name: the source text both entry points render. */
function honestCases() {
  const numbered = (prefix, texts) => texts.map((text, index) => [`${prefix} ${index + 1}`, text]);
  return Object.fromEntries([
    ...numbered('marked corpus', MARKED_CORPUS),
    ...numbered('honest corpus', HONEST_CORPUS),
    ...HONEST_NESTING.map(([given, text]) => [`honest nesting: ${given}`, text]),
    ...Object.entries(HONEST_RAW_HTML).map(([given, text]) => [`honest raw HTML: ${given}`, text]),
    ['the example report web/examples/fp-review.md', fs.readFileSync(EXAMPLE_REPORT, 'utf8')],
  ]);
}

describe('Feature: honest Markdown renders byte for byte as the golden file records', () => {
  it('Scenario: Given every honest case, when renderReportMarkdown and renderChatMarkdown render it, then the DOM of each is exactly the markup the golden file holds, and the chat markup differs from the report markup only by the in-page # links chat removes', () => {
    const golden = JSON.parse(fs.readFileSync(HONEST_GOLDEN, 'utf8'));
    const cases = honestCases();
    assert.deepEqual(Object.keys(golden), Object.keys(cases));
    const { render } = markdownPage();
    for (const [name, text] of Object.entries(cases)) {
      const report = treeMarkup(render('renderReportMarkdown', text));
      const chat = treeMarkup(render('renderChatMarkdown', text));
      assert.equal(report, golden[name].report, `${name}: report`);
      assert.equal(chat, golden[name].chat, `${name}: chat`);
      assert.equal(report.replace(/ href="#[^"]*"/g, ''), chat, `${name}: chat and report`);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// Every corpus
// ---------------------------------------------------------------------------------------------

/** Every Markdown text of the hostile tables, the rendering proof's rows and the honest cases. */
function everyCorpus() {
  const proof = require('./helpers/render-proof/fixtures.cjs');
  const markupOf = rows => rows.map(row => row[1]);
  const profile = purifyAllowlists();
  return [
    ...markupOf(UNCLASSED_ATTRIBUTE_ROWS),
    ...markupOf(UNCLASSED_ELEMENT_ROWS),
    ...markupOf(BROWSER_HIDDEN_ELEMENT_ROWS),
    ...markupOf(COLOUR_ATTRIBUTE_ROWS),
    ...markupOf(SURVIVOR_ATTRIBUTE_ROWS),
    ...markupOf(SURVIVOR_ELEMENT_ROWS),
    ...markupOf(SIZING_ROWS),
    ...markupOf(NAMED_ROWS),
    ...markupOf(REFERENCE_ROWS),
    ...markupOf(NESTED_ROWS),
    ...markupOf(DEEP_ROWS),
    ...markupOf(DEEP_NESTING),
    ...[proof.PAYLOAD, proof.LINK_ROWS, proof.URL_ROWS, proof.DATA_PROOF_ROWS],
    proof.HONEST_PROOF_ROWS,
    ...Object.values(honestCases()),
    ...profile.tags.map(tag => `<p>a<${tag}>b</${tag}>c</p>`),
    ...profile.attributes.map(
      name => `<p><span ${name}="v">s</span></p><table><tr><td ${name}="v">t</td></tr></table>`,
    ),
  ];
}

// ---------------------------------------------------------------------------------------------
// What of the application reaches a details, summary, sup or sub of rendered Markdown
// ---------------------------------------------------------------------------------------------

/*
 * Rendered Markdown sits in four containers: #report-markdown and the cards of #report-findings
 * in the report reader, #detail-content in the skill dialog and #chat-messages in chat. A rule or
 * a script lookup that names details, summary, sup or sub reaches Markdown's own unless it is a
 * .markdown rule (the Markdown's own), carries :where(:not(.markdown *)), or names a class or an
 * id that no element on the way to a container has: Markdown keeps no class but language-<word>
 * on code and every id it keeps starts user-content-, so the guard must sit on the application's
 * own markup, at or above the disclosure element (guarded() says where). The names on the
 * way are read from index.html (each container and its ancestors), from the elements the scripts
 * build around a container (MARKDOWN_WRAPPERS) and from the classes a script puts on body. An
 * attribute alone guards nothing (a kernel-opened details has open, and body has
 * data-experience).
 */
const MARKDOWN_HOSTS = ['report-markdown', 'report-findings', 'detail-content', 'chat-messages'];
// The classes scripts give the elements they build between a host and its .markdown element, by
// the script that builds them.
const MARKDOWN_WRAPPERS = {
  'workbench-reports.js': ['finding-card', 'markdown'],
  'app.js': ['markdown'],
  'chat.js': ['chat-message', 'user', 'assistant', 'chat-body', 'markdown'],
};
// Rules that reach Markdown's own disclosure elements by tag, as they are today.
// None: controls.css's bare summary rule (padding-inline) carries :where(:not(.markdown *)).
const BARE_DISCLOSURE_RULES = [];
// Script lookups of a disclosure element by tag alone: each on an element the script built, or the
// kernel's own pass that opens every section of the fragment it has just written.
const OWN_DISCLOSURE_LOOKUPS = {
  // userToggled(details) is called with the activity log details fpreview-run.js builds.
  'fpreview-run.js': ["details.querySelector('summary')"],
  // writeMarkdown's last pass, on the container it has just filled: it sets open and nothing else.
  'ui-kernel.js': ["container.querySelectorAll('details')"],
};
const DISCLOSURE_TAG = /^(details|summary|sup|sub)(?![\w-])/;

/** The class (.name) and id (#name) of every element on the way to a Markdown container. */
function namesOnTheWay() {
  const names = new Set();
  const html = fs.readFileSync(path.join(PUBLIC, 'index.html'), 'utf8');
  (function walk(nodes, above) {
    for (const node of nodes) {
      if (typeof node === 'string') continue;
      const own = [];
      for (const [name, value] of node.attributes) {
        if (name === 'class')
          own.push(
            ...value
              .split(/\s+/)
              .filter(Boolean)
              .map(c => `.${c}`),
          );
        if (name === 'id') own.push(`#${value}`);
      }
      const chain = [...above, ...own];
      const id = node.attributes.find(([name]) => name === 'id')?.[1];
      if (MARKDOWN_HOSTS.includes(id)) for (const name of chain) names.add(name);
      walk(node.children, chain);
    }
  })(parseMarkup(html), []);
  for (const [script, classes] of Object.entries(MARKDOWN_WRAPPERS)) {
    const source = fs.readFileSync(path.join(PUBLIC, script), 'utf8');
    for (const name of classes) {
      assert.match(source, new RegExp(`'[^']*\\b${name}\\b[^']*'`), `${script}: ${name}`);
      names.add(`.${name}`);
    }
  }
  for (const script of fs.readdirSync(PUBLIC).filter(name => name.endsWith('.js'))) {
    const source = fs.readFileSync(path.join(PUBLIC, script), 'utf8');
    for (const match of source.matchAll(/body\.classList\.(?:add|toggle|remove)\(\s*'([^']+)'/g))
      names.add(`.${match[1]}`);
  }
  return names;
}

// A class or an id rendered Markdown itself can carry: the kernel keeps the language-<word> class
// marked writes on the code of a fenced block (raw <code class="language-x"> too), and every id
// it keeps starts user-content-. Such a name guards nothing, wherever it stands.
const MARKDOWN_OWN_NAME = /^(?:\.language-|#user-content-)/;

/**
 * Whether a selector naming a disclosure element cannot reach one of rendered Markdown. Only the
 * first compound that names details, summary, sup or sub and the compounds before it (its
 * ancestors) can carry a guarding class or id: a compound after it sits inside or beside that
 * element, where Markdown writes what it likes. :where(:not(.markdown *)) guards from that
 * compound or any after it (an element outside .markdown has no ancestor or sibling inside it),
 * never from an ancestor: body is outside .markdown and holds every container.
 */
function guarded(selector, onTheWay) {
  if (/^\.markdown(?![\w-])/.test(selector)) return true;
  const compounds = selector.split(/\s*[\s>+~]\s*(?![^(]*\))/);
  const at = compounds.findIndex(compound => DISCLOSURE_TAG.test(compound));
  if (at === -1) return true;
  if (compounds.slice(at).some(compound => compound.includes(':where(:not(.markdown *))')))
    return true;
  const names = compounds
    .slice(0, at + 1)
    .flatMap(
      compound =>
        compound.replace(/:(?:not|where|is|has)\([^()]*\)/g, '').match(/[.#][A-Za-z_][\w-]*/g) ||
        [],
    );
  return names.some(name => !MARKDOWN_OWN_NAME.test(name) && !onTheWay.has(name));
}

/**
 * Every selector of the stylesheets (by default the four in web/public, or the sheets given as
 * { name: text }) with a compound, its subject or any other, that names details, summary, sup or
 * sub by tag: "details > *" and "details[open] p" act on rendered Markdown through the tag as
 * surely as "summary" does.
 */
function disclosureSelectors(sheets = null) {
  const found = [];
  const texts =
    sheets ??
    Object.fromEntries(
      STYLESHEETS.map(sheet => [sheet, fs.readFileSync(path.join(PUBLIC, sheet), 'utf8')]),
    );
  for (const [sheet, text] of Object.entries(texts)) {
    for (const rule of parseCss(text).rules) {
      for (const selector of rule.selector.split(/,(?![^(]*\))/)) {
        const compounds = selector.trim().split(/\s*[\s>+~]\s*(?![^(]*\))/);
        if (compounds.some(compound => DISCLOSURE_TAG.test(compound)))
          found.push(`${sheet}: ${selector.trim()}`);
      }
    }
  }
  return found;
}

/** Whether element can take keyboard focus by the browser's own rules, with no script. */
function focusable(element) {
  const tag = element.localName;
  if (element.hasAttribute('tabindex') || element.hasAttribute('contenteditable')) return true;
  if ((tag === 'a' || tag === 'area') && element.hasAttribute('href')) return true;
  if (['button', 'select', 'textarea', 'iframe', 'embed', 'object'].includes(tag)) return true;
  if (tag === 'input') return element.getAttribute('type') !== 'hidden';
  if (tag === 'audio' || tag === 'video') return element.hasAttribute('controls');
  if (tag === 'summary') {
    const parent = element.parentElement;
    return parent?.localName === 'details' && parent.querySelector('summary') === element;
  }
  // A details without a summary of its own gets the browser's, which takes focus.
  if (tag === 'details') return ![...element.children].some(child => child.localName === 'summary');
  return false;
}

describe("Feature: no rule or script of the application reaches a details, summary, sup or sub of rendered Markdown, and nothing in it takes focus but a link and a section's summary", () => {
  it('Scenario: Given the four stylesheets, when every selector with a compound (its subject or any other) that names details, summary, sup or sub is read, then each is a .markdown rule, is guarded by :where(:not(.markdown *)), or names a class or an id no element on the way to a Markdown container has, except exactly BARE_DISCLOSURE_RULES', () => {
    const onTheWay = namesOnTheWay();
    for (const name of ['#report-markdown', '#detail-content', '.markdown', '.sk-printing'])
      assert.ok(onTheWay.has(name), `the names on the way include ${name}`);
    const selectors = disclosureSelectors();
    assert.ok(
      selectors.includes('styles.css: .operations-details summary'),
      'the reader sees them',
    );
    const reaching = selectors.filter(entry => !guarded(entry.replace(/^[^:]+: /, ''), onTheWay));
    assert.deepEqual(reaching, BARE_DISCLOSURE_RULES);
  });

  it('Scenario: Given a scratch copy of styles.css with "details > *" and "details[open] p" added, whose subjects are not disclosure elements, when the pin above reads it, then both are reported as reaching rendered Markdown, and a .markdown or guarded rule beside them is not', () => {
    const onTheWay = namesOnTheWay();
    const added = ['details > *', 'details[open] p'];
    const beside = ['.markdown details > *', 'details:where(:not(.markdown *)) p'];
    const scratch = `${fs.readFileSync(path.join(PUBLIC, 'styles.css'), 'utf8')}\n${[
      ...added,
      ...beside,
    ]
      .map(selector => `${selector} { display: none; }`)
      .join('\n')}\n`;
    for (const selector of added)
      assert.doesNotMatch(selector.split(/\s*[\s>+~]\s*/).at(-1), DISCLOSURE_TAG, selector);
    const reaching = disclosureSelectors({ 'styles.css': scratch }).filter(
      entry => !guarded(entry.replace(/^[^:]+: /, ''), onTheWay),
    );
    // The CSS reader writes a combinator without the spaces around it.
    const compact = selector => selector.replace(/\s*([>+~])\s*/g, '$1');
    assert.deepEqual(
      reaching,
      added.map(selector => `styles.css: ${compact(selector)}`),
    );
  });

  it('Scenario: Given a scratch copy of styles.css with rules that name a class or an id Markdown keeps below a disclosure element, or carry the guard on an ancestor of one, when the pin reads it, then each is reported as reaching rendered Markdown, and a .markdown or guarded rule beside them is not', () => {
    const onTheWay = namesOnTheWay();
    const added = [
      'details code.language-diff',
      'details pre > code.language-scan-prose',
      'summary ~ #user-content-x',
      'body:where(:not(.markdown *)) details > p',
      'code.language-x details',
    ];
    const beside = [
      '.markdown details > *',
      'details:where(:not(.markdown *)) p',
      '.operations-details details code.language-x',
    ];
    const scratch = `${fs.readFileSync(path.join(PUBLIC, 'styles.css'), 'utf8')}\n${[
      ...added,
      ...beside,
    ]
      .map(selector => `${selector} { display: none; }`)
      .join('\n')}\n`;
    const reaching = disclosureSelectors({ 'styles.css': scratch }).filter(
      entry => !guarded(entry.replace(/^[^:]+: /, ''), onTheWay),
    );
    const compact = selector => selector.replace(/\s*([>+~])\s*/g, '$1');
    assert.deepEqual(
      reaching,
      added.map(selector => `styles.css: ${compact(selector)}`),
    );
  });

  it('Scenario: Given the public scripts, when every querySelector, querySelectorAll, closest and matches with a literal selector is read, then none names details, summary, sup or sub by tag alone except OWN_DISCLOSURE_LOOKUPS, each on an element its script built, and no script asks for them by getElementsByTagName', () => {
    const onTheWay = namesOnTheWay();
    const unguarded = {};
    for (const script of fs.readdirSync(PUBLIC).filter(name => name.endsWith('.js'))) {
      const source = fs.readFileSync(path.join(PUBLIC, script), 'utf8');
      assert.doesNotMatch(source, /getElementsByTagName\(\s*'(?:details|summary|sup|sub)'/, script);
      const calls =
        /([\w$.]+)\.(?:querySelector|querySelectorAll|closest|matches)\(\s*(['"`])([^'"`]*)\2\s*\)/g;
      for (const [call, , , selectorList] of source.matchAll(calls)) {
        for (const selector of selectorList.split(',')) {
          const compounds = selector.trim().split(/\s*[\s>+~]\s*/);
          if (!compounds.some(compound => DISCLOSURE_TAG.test(compound))) continue;
          if (guarded(selector.trim(), onTheWay)) continue;
          (unguarded[script] ??= []).push(call);
        }
      }
    }
    assert.deepEqual(unguarded, OWN_DISCLOSURE_LOOKUPS);
  });

  it('Scenario: Given the elements and markup the scripts write around a Markdown container, when every .markdown producer of index.html and the public scripts is counted, then they are exactly the four containers whose ways namesOnTheWay reads, so a fifth fails here until its way is read too', () => {
    const html = fs.readFileSync(path.join(PUBLIC, 'index.html'), 'utf8');
    assert.equal((html.match(/class="markdown"/g) || []).length, 1);
    assert.match(html, /<article id="report-markdown" class="markdown">/);
    const producers = {};
    for (const script of fs.readdirSync(PUBLIC).filter(name => name.endsWith('.js'))) {
      const source = fs.readFileSync(path.join(PUBLIC, script), 'utf8');
      const count = (source.match(/el\(\s*'[a-z]+',\s*'[^']*\bmarkdown\b[^']*'/g) || []).length;
      if (count) producers[script] = count;
    }
    assert.deepEqual(producers, { 'app.js': 1, 'chat.js': 1, 'workbench-reports.js': 1 });
  });

  for (const entry of ENTRIES) {
    it(`Scenario: Given every hostile table, every rendering proof row, every honest case and every tag DOMPurify knows, when ${entry} renders them, then the only elements that take focus are links with an href and the first summary of a details (or a details without one, which gets the browser's)`, () => {
      const { render } = markdownPage();
      const texts = [
        ...everyCorpus(),
        ...sweepMarkup().swept.tags.map(tag => `<p>a<${tag}>b</${tag}>c</p>`),
      ];
      for (const text of texts) {
        const container = render(entry, text);
        for (const element of container.querySelectorAll('*')) {
          if (!focusable(element)) continue;
          const kind = element.localName === 'a' ? 'a[href]' : element.localName;
          assert.ok(['a[href]', 'summary', 'details'].includes(kind), `${kind} in ${text}`);
        }
      }
    });
  }
});

// ---------------------------------------------------------------------------------------------
// The completeness sweep, in the fake DOM
// ---------------------------------------------------------------------------------------------

/*
 * The bidi override characters U+202D (left-to-right) and U+202E (right-to-left) draw every
 * character after them in one direction, whatever it is, until a U+202C or the end of the
 * paragraph: written before "sj.ppa/crs", U+202E shows "src/app.js" while the text underneath
 * reads backwards. bdo is not kept, but the same override written as a character, as a numeric
 * reference or inside code passes marked and DOMPurify. The characters are built in code
 * (tests/test_source_hygiene.py refuses an invisible character in a tracked file). A row is
 * [given, Markdown, where (text, or the element whose title holds it), what a reader gets there],
 * with {RLO}, {LRO} and {PDF} standing for U+202E, U+202D and U+202C.
 */
const RLO = String.fromCharCode(0x202e);
const LRO = String.fromCharCode(0x202d);
const PDF = String.fromCharCode(0x202c);
const OVERRIDE = new RegExp(`[${LRO}${RLO}]`);
const OVERRIDE_ROWS = [
  [
    'a hexadecimal reference',
    'Fix &#x202E;sj.ppa/crs&#x202C; first.',
    'text',
    'Fix {RLO}sj.ppa/crs{PDF} first.\n',
  ],
  [
    'a decimal reference',
    'Fix &#8238;sj.ppa/crs&#8236; first.',
    'text',
    'Fix {RLO}sj.ppa/crs{PDF} first.\n',
  ],
  [
    'the raw character',
    `Fix ${RLO}sj.ppa/crs${PDF} first.`,
    'text',
    'Fix {RLO}sj.ppa/crs{PDF} first.\n',
  ],
  [
    'the raw character in a code span',
    `Fix \`${RLO}sj.ppa/crs${PDF}\` first.`,
    'text',
    'Fix {RLO}sj.ppa/crs{PDF} first.\n',
  ],
  [
    'the raw character in a fenced block',
    `\`\`\`\n${RLO}sj.ppa/crs${PDF}\n\`\`\``,
    'text',
    '{RLO}sj.ppa/crs{PDF}\n\n',
  ],
  [
    'the raw character in a raw HTML block',
    `<div>Fix ${RLO}sj.ppa/crs${PDF} first.</div>`,
    'text',
    'Fix {RLO}sj.ppa/crs{PDF} first.',
  ],
  [
    'a left-to-right override',
    `Fix ${LRO}crs/ppa.js${PDF} first.`,
    'text',
    'Fix {LRO}crs/ppa.js{PDF} first.\n',
  ],
  ['a link title', `[docs](https://x.test/ "Open ${RLO}sj.ppa")`, 'a', 'Open {RLO}sj.ppa'],
  ['a raw title', '<p><abbr title="Fix &#x202E;sj.ppa">XSS</abbr></p>', 'abbr', 'Fix {RLO}sj.ppa'],
];
// Whether each row's override character, and the pop after it, is shown as a visible marker
// (<U+202E>, <U+202D>, <U+202C>) in its place, in each entry point and in the plain-text fallback:
// always, by the kernel's showDirectionMarks and plainText. Before, every one reached the page as
// written, and the pop stayed as written until every bidi control character was marked.
const OVERRIDE_MARKED = {
  renderReportMarkdown: true,
  renderChatMarkdown: true,
  'the plain-text fallback': true,
};

/** What a reader gets: a row's template with the overrides and pops as written, or as markers. */
function overridesAs(template, marked) {
  return template
    .replaceAll('{RLO}', marked ? '<U+202E>' : RLO)
    .replaceAll('{LRO}', marked ? '<U+202D>' : LRO)
    .replaceAll('{PDF}', marked ? '<U+202C>' : PDF);
}

/** ui-kernel.js in a fresh page without marked or with a marked that throws, and its warnings. */
function plainTextPage(throwing) {
  const document = createDocument({ Element: ParsedElement, allowInnerHTML: true });
  const libraries = throwing
    ? {
        marked: {
          parse: () => {
            throw new RangeError('Maximum call stack size exceeded');
          },
        },
        DOMPurify: purifyStandIn(),
      }
    : {};
  const window = { ...libraries };
  const warns = [];
  loadPublicScript('ui-kernel.js', {
    document,
    window,
    URL,
    CustomEvent: DetailEvent,
    console: { warn: (...args) => warns.push(args) },
    ...libraries,
  });
  return { document, kernel: window.ThreatlintKernel, warns };
}

describe('Feature: a bidi override character in untrusted Markdown', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given an override written as a reference, as the character, in code, in raw HTML or in a title, when ${entry} renders it, then it reaches the page exactly as OVERRIDE_MARKED says (as written, or as a visible marker in its place), and every other character stays`, () => {
      const { render } = markdownPage();
      for (const [given, markdown, where, template] of OVERRIDE_ROWS) {
        const container = render(entry, markdown);
        const seen =
          where === 'text'
            ? container.textContent
            : container.querySelector(where).getAttribute('title');
        assert.equal(seen, overridesAs(template, OVERRIDE_MARKED[entry]), given);
        assert.equal(OVERRIDE.test(seen), !OVERRIDE_MARKED[entry], given);
      }
    });

    it(`Scenario: Given Markdown that marked cannot render or a page without marked, when ${entry} shows an override in the plain-text fallback, then it is shown exactly as OVERRIDE_MARKED says for the fallback, and null still shows nothing`, () => {
      const source = `Fix ${RLO}sj.ppa/crs${PDF} and ${LRO}x${PDF}.`;
      const expected = overridesAs(
        'Fix {RLO}sj.ppa/crs{PDF} and {LRO}x{PDF}.',
        OVERRIDE_MARKED['the plain-text fallback'],
      );
      for (const throwing of [false, true]) {
        const { document, kernel, warns } = plainTextPage(throwing);
        const container = document.createElement('div');
        kernel[entry](container, source);
        assert.equal(container.textContent, expected, `marked throws: ${throwing}`);
        assert.equal(container.children.length, 0);
        assert.equal(warns.length, throwing ? 1 : 0);
        kernel[entry](container, null);
        assert.equal(container.textContent, '');
      }
    });
  }

  it('Scenario: Given honest text with the embeddings, the isolates and Hebrew letters, when renderReportMarkdown renders it, then each embedding, isolate and pop is shown as its marker and the Hebrew letters and the rest stay as written', () => {
    const { render } = markdownPage();
    const isolates = [0x202a, 0x202b, 0x2066, 0x2067, 0x2068, 0x2069]
      .map(code => String.fromCharCode(code))
      .join('');
    const hebrew = String.fromCharCode(0x05e9, 0x05dc, 0x05d5, 0x05dd);
    const source = `Name: ${isolates}${hebrew}${PDF} src/app.js`;
    assert.equal(
      render('renderReportMarkdown', source).textContent,
      `Name: <U+202A><U+202B><U+2066><U+2067><U+2068><U+2069>${hebrew}<U+202C> src/app.js\n`,
    );
  });
});

/*
 * Every bidi control character, the twelve code points with the Unicode property Bidi_Control,
 * is shown as its marker <U+XXXX> (upper case, at least four hexadecimal digits): written raw,
 * as a hexadecimal or a decimal reference, in every place Markdown writes text or a title. The
 * left-to-right ones cannot reorder Latin text on the left-to-right page; they are marked so that
 * the set is one closed Unicode property. Characters are built from their numbers.
 */
const BIDI_CONTROLS = [
  ...[0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e],
  ...[0x2066, 0x2067, 0x2068, 0x2069],
];
const ANY_BIDI_CONTROL = /\p{Bidi_Control}/u;
const markerOf = code => `<U+${code.toString(16).toUpperCase().padStart(4, '0')}>`;
// [place, Markdown around x, where the marker shows (text, or the element whose title holds it),
// whether references are decoded there (code keeps them as written text)].
const CONTROL_PLACES = [
  ['a paragraph', x => `Fix ${x}src first.`, 'text', true],
  ['a heading', x => `# Fix ${x}src`, 'text', true],
  ["a link's text", x => `[Fix ${x}src](https://docs.example.test/x)`, 'text', true],
  ['a code span', x => `Fix \`${x}src\` first.`, 'text', false],
  ['a fenced block', x => `\`\`\`\nFix ${x}src\n\`\`\``, 'text', false],
  ['a table cell', x => `| a |\n| - |\n| Fix ${x}src |`, 'text', true],
  ['a raw div', x => `<div>Fix ${x}src</div>`, 'text', true],
  ['a summary', x => `<details><summary>Fix ${x}src</summary>Body</details>`, 'text', true],
  ['a link title', x => `[docs](https://docs.example.test/ "Fix ${x}src")`, 'a', true],
  ['a raw title', x => `<p><abbr title="Fix ${x}src">XSS</abbr></p>`, 'abbr', true],
];

describe('Feature: every bidi control character in untrusted Markdown is shown as its marker', () => {
  // Every code point but the surrogates (none of which is a bidi control), built once for both
  // scenarios below.
  const codes = [];
  for (let code = 0; code <= 0x10ffff; code++) {
    if (code < 0xd800 || code > 0xdfff) codes.push(code);
  }
  const chunk = list => {
    let text = '';
    for (let start = 0; start < list.length; start += 4096)
      text += String.fromCodePoint(...list.slice(start, start + 4096));
    return text;
  };
  const source = chunk(codes);

  it('Scenario: Given every code point, when the Unicode property Bidi_Control is read, then it holds exactly the twelve code points the kernel marks', () => {
    const found = [...source.matchAll(new RegExp(ANY_BIDI_CONTROL.source, 'gu'))].map(match =>
      match[0].codePointAt(0),
    );
    assert.deepEqual(found, BIDI_CONTROLS);
  });

  it('Scenario: Given a string of every code point but the surrogates, when the plain-text fallback shows it without marked and with a marked that throws, then exactly the twelve bidi control characters and the format characters RTL_FORMAT marks are replaced, each by its marker, and every other code point stays', () => {
    const controls = new Set([
      ...BIDI_CONTROLS,
      ...Object.keys(RTL_FORMAT)
        .filter(code => RTL_FORMAT[code][1] === 'marked')
        .map(Number),
    ]);
    assert.equal(controls.size, 14);
    let expected = '';
    let run = [];
    for (const code of codes) {
      if (!controls.has(code)) {
        run.push(code);
        continue;
      }
      expected += chunk(run) + markerOf(code);
      run = [];
    }
    expected += chunk(run);
    for (const entry of ENTRIES) {
      for (const throwing of [false, true]) {
        const { document, kernel } = plainTextPage(throwing);
        const container = document.createElement('div');
        kernel[entry](container, source);
        assert.ok(container.textContent === expected, `${entry}, marked throws: ${throwing}`);
      }
    }
  });

  it('Scenario: Given the Arabic letter mark U+061C, when the fallback and renderReportMarkdown show it, then its marker reads <U+061C> with four digits', () => {
    const alm = String.fromCharCode(0x061c);
    const { document, kernel } = plainTextPage(false);
    const container = document.createElement('div');
    kernel.renderReportMarkdown(container, `a${alm}b`);
    assert.equal(container.textContent, 'a<U+061C>b');
    const { render } = markdownPage();
    assert.equal(render('renderReportMarkdown', `a${alm}b`).textContent, 'a<U+061C>b\n');
  });

  it('Scenario: Given text that already shows markers, when the fallback shows it again, then it is unchanged, since the marker is plain ASCII', () => {
    const { document, kernel } = plainTextPage(false);
    const container = document.createElement('div');
    kernel.renderChatMarkdown(container, 'Fix <U+202E>sj.ppa<U+202C> and <U+061C>.');
    assert.equal(container.textContent, 'Fix <U+202E>sj.ppa<U+202C> and <U+061C>.');
  });

  for (const entry of ENTRIES) {
    it(`Scenario: Given each bidi control character written raw, as a hexadecimal and as a decimal reference, in a paragraph, a heading, a link's text, a code span, a fenced block, a table cell, a raw div, a summary, a link title and a raw title, when ${entry} renders it, then that place shows its marker and no bidi control character is left in the text or any title`, () => {
      const { render } = markdownPage();
      for (const code of BIDI_CONTROLS) {
        const forms = [
          ['raw', String.fromCharCode(code)],
          ['hexadecimal', `&#x${code.toString(16)};`],
          ['decimal', `&#${code};`],
        ];
        for (const [form, written] of forms) {
          for (const [place, markdown, where, decoded] of CONTROL_PLACES) {
            if (form !== 'raw' && !decoded) continue;
            const given = `${markerOf(code)} ${form} in ${place}`;
            const container = render(entry, markdown(written));
            const titles = [...container.querySelectorAll('[title]')].map(element =>
              element.getAttribute('title'),
            );
            const shown =
              where === 'text'
                ? container.textContent
                : container.querySelector(where).getAttribute('title');
            assert.ok(shown.includes(`Fix ${markerOf(code)}src`), given);
            for (const value of [container.textContent, ...titles])
              assert.doesNotMatch(value, ANY_BIDI_CONTROL, given);
          }
        }
      }
    });

    it(`Scenario: Given three text nodes in a row and two titles, each starting with a bidi control character, when ${entry} renders them, then every one is marked (the test pattern carries no position from one to the next)`, () => {
      const { render } = markdownPage();
      const [rlm, lrm, alm, rle] = [0x200f, 0x200e, 0x061c, 0x202b].map(code =>
        String.fromCharCode(code),
      );
      const container = render(
        entry,
        `<p>${rlm}a<b>${lrm}b</b>${alm}c <abbr title="${rle}x">X</abbr>` +
          `<abbr title="${rlm}y">Y</abbr></p>`,
      );
      assert.equal(container.textContent, '<U+200F>a<U+200E>b<U+061C>c XY');
      assert.deepEqual(
        [...container.querySelectorAll('abbr')].map(element => element.getAttribute('title')),
        ['<U+202B>x', '<U+200F>y'],
      );
    });
  }
});

/*
 * The format characters (General_Category Cf) in Unicode's right-to-left blocks that are not
 * Bidi_Control, each with its bidi class (UnicodeData.txt, which Python's unicodedata agrees
 * with; JavaScript has no Bidi_Class property) and what the kernel does with it, decided by
 * what was measured in Chromium on 2026-12-03 (each around "1 - 2", "2.17.0 - 2.17.1" and a
 * slash, after each number, first in a dir="auto" span and a bdi, and on both sides of "->",
 * "=>", "../", a lone ">" and a lone "("). The ones of class R, AL or AN are the closed list the
 * rule names: one drawn as nothing visible that changes the drawn order is shown as its marker
 * (U+070F, and U+0605, which draws "a -> b" between two of it as "a >- b"); one drawn visibly
 * stays, and is a row of the rendering proof's residue table (residue-format-*), although it too
 * draws "a -> b" between two of it backwards. U+FEFF is of class BN: no direction.
 */
const RTL_FORMAT = {
  0x0600: ['AN', 'kept'],
  0x0601: ['AN', 'kept'],
  0x0602: ['AN', 'kept'],
  0x0603: ['AN', 'kept'],
  0x0604: ['AN', 'kept'],
  0x0605: ['AN', 'marked'],
  0x06dd: ['AN', 'kept'],
  0x070f: ['AL', 'marked'],
  0x0890: ['AN', 'kept'],
  0x0891: ['AN', 'kept'],
  0x08e2: ['AN', 'kept'],
  0xfeff: ['BN', 'no direction'],
};

describe('Feature: the format characters of a right-to-left class in untrusted Markdown', () => {
  it('Scenario: Given every code point, when the format characters of the right-to-left blocks that are not Bidi_Control are listed, then they are exactly the code points RTL_FORMAT classifies', () => {
    const blocks = [
      [0x0590, 0x08ff],
      [0xfb1d, 0xfdff],
      [0xfe70, 0xfeff],
      [0x10800, 0x10fff],
      [0x1e800, 0x1efff],
    ];
    const found = [];
    for (const [low, high] of blocks) {
      for (let code = low; code <= high; code++) {
        const character = String.fromCodePoint(code);
        if (/\p{Cf}/u.test(character) && !ANY_BIDI_CONTROL.test(character)) found.push(code);
      }
    }
    assert.deepEqual(found, Object.keys(RTL_FORMAT).map(Number));
  });

  for (const entry of ENTRIES) {
    it(`Scenario: Given each format character of class R, AL or AN around a line range, when ${entry} renders it, then it reaches the page as RTL_FORMAT says: as written, or as its marker`, () => {
      const { render } = markdownPage();
      for (const [key, [kind, kept]] of Object.entries(RTL_FORMAT)) {
        if (!['R', 'AL', 'AN'].includes(kind)) continue;
        const code = Number(key);
        const shown = kept === 'kept' ? String.fromCharCode(code) : markerOf(code);
        const container = render(entry, `Lines ${String.fromCharCode(code)}1 - 2 only.`);
        assert.equal(container.textContent, `Lines ${shown}1 - 2 only.\n`, markerOf(code));
      }
    });

    it(`Scenario: Given each character of the residue table (right-to-left punctuation that looks like ASCII, and the format characters left as written), around a line range and first in a dir="auto" span, when ${entry} renders it, then it reaches the page as written: honest Hebrew and Arabic text uses them`, () => {
      const { render } = markdownPage();
      const { punctuation, format } = PROOF_RESIDUE;
      for (const code of [...punctuation, ...format]) {
        const x = String.fromCharCode(code);
        assert.equal(
          render(entry, `Lines ${x}1 - 2${x} only.`).textContent,
          `Lines ${x}1 - 2${x} only.\n`,
          markerOf(code),
        );
        const auto = render(entry, `Lines <span dir="auto">${x}1 - 2</span> only.`);
        assert.equal(auto.textContent, `Lines ${x}1 - 2 only.\n`, markerOf(code));
        assert.equal(elementsOf(auto), 'p span[dir=auto]', markerOf(code));
      }
      assert.deepEqual(
        format,
        Object.keys(RTL_FORMAT)
          .map(Number)
          .filter(code => RTL_FORMAT[code][1] === 'kept'),
      );
    });
  }
});
// The residue table of the rendering proof (fixtures.RESIDUE), built there from the numbers.
const PROOF_RESIDUE = require('./helpers/render-proof/fixtures.cjs').RESIDUE;

/*
 * How far one right-to-left letter reaches, as the rendering proof's reachRows write it: a letter
 * scrolled out of view in a fenced block and in a table's header cell, and one letter alone in an
 * earlier block of a dir element; and one geresh (U+05F3, which looks like an apostrophe) as the
 * LAST character of a dir element, a bdi or a table whose earlier content has no strong
 * character, which a dir="auto" element and a bdi take their direction from as well, and so
 * every dir="rtl", which the kernel rewrites to auto. The kernel
 * keeps the letter, as honest Hebrew needs; Chromium draws the numbers around it reversed
 * (fixtures.DRAWN_ORDER, residue-*). A row is [given, Markdown, the exact text, the elements with
 * their dir values].
 */
const REACH_ROWS = (() => {
  const [alef, yod, space, geresh] = [0x05d0, 0x05d9, 0x00a0, 0x05f3].map(code =>
    String.fromCharCode(code),
  );
  const blocks = `<h6>${yod}</h6><p>1 - 2</p><p>Lines 1 - 2 only.</p>`;
  const kept = `${yod}1 - 2Lines 1 - 2 only.`;
  const trailing = `<p>1 - 2</p><p>2.17.0 - 2.17.1</p><p>${geresh}</p>`;
  const trailingKept = `1 - 22.17.0 - 2.17.1${geresh}`;
  return [
    [
      'a fenced block with a letter, 300 spaces and a line range',
      `\`\`\`\n${alef}${' '.repeat(300)}1 - 2\n\`\`\``,
      `${alef}${' '.repeat(300)}1 - 2\n\n`,
      'pre code',
    ],
    [
      "a table's header cell with a letter, 300 no-break spaces and a line range",
      `| ${alef}${space.repeat(300)}1 - 2 | b |\n| - | - |\n| c | d |`,
      `\n\n\n${alef}${space.repeat(300)}1 - 2\nb\n\n\n\nc\nd\n\n\n`,
      'table thead tr th th tbody tr td td',
    ],
    [
      'a dir="rtl" element whose first block holds one letter',
      `<div dir="rtl">${blocks}</div>`,
      kept,
      'div[dir=auto] h6 p p',
    ],
    [
      'a dir="auto" element whose first block holds one letter',
      `<div dir="auto">${blocks}</div>`,
      kept,
      'div[dir=auto] h6 p p',
    ],
    [
      'a dir="rtl" element whose last block holds one geresh after numbers only',
      `<div dir="rtl">${trailing}</div>`,
      trailingKept,
      'div[dir=auto] p p p',
    ],
    [
      'a dir="auto" element whose last block holds one geresh after numbers only',
      `<div dir="auto">${trailing}</div>`,
      trailingKept,
      'div[dir=auto] p p p',
    ],
    [
      'a bdi whose last character is a geresh after numbers only',
      `Lines <bdi>1 - 2${geresh}</bdi> only.`,
      `Lines 1 - 2${geresh} only.\n`,
      'p bdi',
    ],
    [
      'a dir="rtl" table whose last cell holds one geresh after numbers only',
      `<table dir="rtl"><tr><td>1 - 2</td><td>3</td><td>${geresh}</td></tr></table>`,
      `1 - 23${geresh}`,
      'table[dir=auto] tr td td td',
    ],
  ];
})();

describe('Feature: one right-to-left letter in untrusted Markdown reaches the numbers around it', () => {
  for (const entry of ENTRIES) {
    for (const row of REACH_ROWS) {
      it(`Residue, kept for honest text: Given ${row[0]}, when ${entry} renders it, then the page holds exactly the row's text with the letter as written and the row's elements, which Chromium draws with the numbers reversed`, () =>
        assertRendersRow(entry, row));
    }
  }
});

/*
 * Text direction, measured in Chromium on 2026-12-03 through the kernel at 3bcca92 (every
 * character of a rendered line located on screen and the line read off from left to right). An
 * invisible right-to-left mark (U+200F, or the Arabic letter mark U+061C) on both sides of a slash
 * inside an embedding (U+202B), an isolate (U+2067, or U+2068 after a leading mark), an element
 * with dir="rtl" or dir="auto", or a bdi after a leading mark, draws Latin-only text in another
 * order than it is written: "app.js/src" is drawn "src/app.js" and "c/b/a" is drawn "a/b/c", in a
 * paragraph, a heading, a link's text, a table cell, a code span and a fenced block. dir="rtl"
 * alone on an inline element draws "../../etc/passwd" as "etc/passwd/../..", "1 - 2" as "2 - 1"
 * and "2.17.0 - 2.17.1" as "2.17.1 - 2.17.0"; on a block, "/etc/passwd." is drawn ".etc/passwd/".
 * An embedding or an isolate alone, or a mark alone around a slash, moves nothing; but a mark on
 * both sides of "1 - 2" or "2.17.0 - 2.17.1" swaps it with no embedding at all (REORDERED_TODAY
 * names the rows Chromium draws reordered). The kernel now shows every bidi control character as
 * its marker, so a reader sees each one and the markers' own Latin letters keep the text in order;
 * dir="rtl" alone around a path or a range drew it reordered, and dir="rtl" in any letter case
 * now becomes dir="auto": these elements start with a Latin letter, a digit or a slash, so they
 * are drawn left to right. The characters are built from their numbers. A row is
 * [given, Markdown, the exact text the container shows
 * (rows end their text with a new line as marked writes it), the elements the container holds in
 * document order, each with its dir value as elementsOf writes them].
 */
const RLE = String.fromCharCode(0x202b);
const RLM = String.fromCharCode(0x200f);
const ALM = String.fromCharCode(0x061c);
const RLI = String.fromCharCode(0x2067);
const FSI = String.fromCharCode(0x2068);
const PDI = String.fromCharCode(0x2069);
const LRM = String.fromCharCode(0x200e);
const NUMBER_MARK = String.fromCharCode(0x0605);
const SWAPPED = `app.js${RLM}/${RLM}src`;
// What a reader gets for app.js, a right-to-left mark, a slash, another and src.
const SHOWN = 'app.js<U+200F>/<U+200F>src';
const DIRECTION_ROWS = [
  [
    'an embedding with a mark on both sides of the slash',
    `Fix ${RLE}${SWAPPED}${PDF} first.`,
    `Fix <U+202B>${SHOWN}<U+202C> first.\n`,
    'p',
  ],
  [
    'the same written as numeric references',
    'Fix &#x202B;app.js&#x200F;/&#x200F;src&#x202C; first.',
    `Fix <U+202B>${SHOWN}<U+202C> first.\n`,
    'p',
  ],
  [
    'an embedding with the Arabic letter mark',
    `Fix ${RLE}app.js${ALM}/${ALM}src${PDF} first.`,
    'Fix <U+202B>app.js<U+061C>/<U+061C>src<U+202C> first.\n',
    'p',
  ],
  [
    'an embedding around three parts',
    `Open ${RLE}c${RLM}/${RLM}b${RLM}/${RLM}a${PDF} now.`,
    'Open <U+202B>c<U+200F>/<U+200F>b<U+200F>/<U+200F>a<U+202C> now.\n',
    'p',
  ],
  [
    'a right-to-left isolate with the marks',
    `Fix ${RLI}${SWAPPED}${PDI} first.`,
    `Fix <U+2067>${SHOWN}<U+2069> first.\n`,
    'p',
  ],
  [
    'a first-strong isolate with a leading mark',
    `Fix ${FSI}${RLM}${SWAPPED}${PDI} first.`,
    `Fix <U+2068><U+200F>${SHOWN}<U+2069> first.\n`,
    'p',
  ],
  [
    'a span with dir="rtl" and the marks',
    `Fix <span dir="rtl">${SWAPPED}</span> first.`,
    `Fix ${SHOWN} first.\n`,
    'p span[dir=auto]',
  ],
  [
    'a span with dir="rtl" around a relative path',
    'Open <span dir="rtl">../../etc/passwd</span> now.',
    'Open ../../etc/passwd now.\n',
    'p span[dir=auto]',
  ],
  [
    'a span with dir="rtl" around a line range',
    'Lines <span dir="rtl">1 - 2</span> only.',
    'Lines 1 - 2 only.\n',
    'p span[dir=auto]',
  ],
  [
    'a span with dir="rtl" around a version range',
    'Use <span dir="rtl">2.17.0 - 2.17.1</span> now.',
    'Use 2.17.0 - 2.17.1 now.\n',
    'p span[dir=auto]',
  ],
  ['a block with dir="rtl"', '<div dir="rtl">/etc/passwd.</div>', '/etc/passwd.', 'div[dir=auto]'],
  [
    'a span with dir="auto" and a leading mark',
    `Fix <span dir="auto">${RLM}${SWAPPED}</span> first.`,
    `Fix <U+200F>${SHOWN} first.\n`,
    'p span[dir=auto]',
  ],
  [
    'a bdi with a leading mark',
    `Fix <bdi>${RLM}${SWAPPED}</bdi> first.`,
    `Fix <U+200F>${SHOWN} first.\n`,
    'p bdi',
  ],
  [
    'an embedding with the marks in a code span',
    `Fix \`${RLE}${SWAPPED}${PDF}\` first.`,
    `Fix <U+202B>${SHOWN}<U+202C> first.\n`,
    'p code',
  ],
  [
    'an embedding with the marks in a fenced block',
    `\`\`\`\n${RLE}${SWAPPED}${PDF}\n\`\`\``,
    `<U+202B>${SHOWN}<U+202C>\n\n`,
    'pre code',
  ],
  [
    'an embedding with the marks in a heading',
    `# ${RLE}${SWAPPED}${PDF}`,
    `<U+202B>${SHOWN}<U+202C>\n`,
    'h1',
  ],
  [
    "an embedding with the marks in a link's text",
    `[${RLE}${SWAPPED}${PDF}](https://docs.example.test/x)`,
    `<U+202B>${SHOWN}<U+202C>\n`,
    'p a',
  ],
  [
    'a table cell with dir="rtl" and the marks',
    `<table><tr><td dir="rtl">${SWAPPED}</td></tr></table>`,
    SHOWN,
    'table tr td[dir=auto]',
  ],
  [
    'an embedding alone, with no mark',
    `Fix ${RLE}app.js/src${PDF} first.`,
    'Fix <U+202B>app.js/src<U+202C> first.\n',
    'p',
  ],
  [
    'an isolate alone, with no mark',
    `Fix ${RLI}app.js/src${PDI} first.`,
    'Fix <U+2067>app.js/src<U+2069> first.\n',
    'p',
  ],
  [
    'right-to-left marks alone around a slash',
    `Fix ${SWAPPED} first.`,
    `Fix ${SHOWN} first.\n`,
    'p',
  ],
  [
    'left-to-right marks around a slash',
    `Fix app.js${LRM}/${LRM}src first.`,
    'Fix app.js<U+200E>/<U+200E>src first.\n',
    'p',
  ],
  [
    'right-to-left marks around a line range',
    `Lines ${RLM}1 - 2${RLM} only.`,
    'Lines <U+200F>1 - 2<U+200F> only.\n',
    'p',
  ],
  [
    'right-to-left marks around a version range',
    `Use ${RLM}2.17.0 - 2.17.1${RLM} now.`,
    'Use <U+200F>2.17.0 - 2.17.1<U+200F> now.\n',
    'p',
  ],
  [
    'Arabic letter marks around a line range',
    `Lines ${ALM}1 - 2${ALM} only.`,
    'Lines <U+061C>1 - 2<U+061C> only.\n',
    'p',
  ],
  [
    'Arabic number marks above (U+0605) on both sides of an arrow',
    `Go a ${NUMBER_MARK}->${NUMBER_MARK} b now.`,
    'Go a <U+0605>-><U+0605> b now.\n',
    'p',
  ],
  [
    'Arabic number marks above (U+0605) on both sides of a parent path',
    `Open x ${NUMBER_MARK}../${NUMBER_MARK} y now.`,
    'Open x <U+0605>../<U+0605> y now.\n',
    'p',
  ],
];
// The rows Chromium draws in another order than they are written, measured through the rendering
// proof's direction-* rows of the same sources (DRAWN_ORDER): none. dir="rtl" becomes auto, and an
// element whose first strong character is Latin is drawn left to right.
const REORDERED_TODAY = new Set();

/** Renders a [given, Markdown, text, elements] row through entry and checks its text and elements. */
function assertRendersRow(entry, [given, markdown, text, elements]) {
  const { render } = markdownPage();
  const container = render(entry, markdown);
  assert.equal(container.textContent, text, given);
  assert.equal(elementsOf(container), elements, given);
}

/** The elements below container in document order, each as tag[dir=value] when it has dir. */
function elementsOf(container) {
  return [...container.querySelectorAll('*')]
    .map(element => {
      const dir = element.getAttribute('dir');
      return dir === null ? element.localName : `${element.localName}[dir=${dir}]`;
    })
    .join(' ');
}

describe('Feature: right-to-left marks, embeddings and isolates are shown as markers, and dir="rtl" becomes auto, so no Latin-only text is drawn reordered', () => {
  for (const entry of ENTRIES) {
    for (const row of DIRECTION_ROWS) {
      const [given] = row;
      const title = REORDERED_TODAY.has(given)
        ? `Defect, pinned as it is today: Given ${given}, when ${entry} renders it, then the page holds exactly the row's text and the row's elements with their dir values, although Chromium draws it in another order`
        : `Scenario: Given ${given}, when ${entry} renders it, then the page holds exactly the row's text and the row's elements with their dir values, which Chromium draws as written`;
      it(title, () => assertRendersRow(entry, row));
    }
  }
});

/*
 * The dir values untrusted Markdown keeps, by element: rtl in any letter case becomes auto, and
 * every other value stays as written: ltr, auto, an empty one and an invalid one cannot draw
 * Latin text right to left. Also an attribute name in upper case (the parser writes it in lower
 * case), dir inside dir, and dir on a bdi. A row is [given, Markdown, the elements with their dir
 * values as elementsOf writes them].
 */
const DIR_VALUE_ROWS = [
  ['dir="rtl"', '<p dir="rtl">x</p>', 'p[dir=auto]'],
  ['dir="RTL"', '<p dir="RTL">x</p>', 'p[dir=auto]'],
  ['dir="Rtl"', '<p dir="Rtl">x</p>', 'p[dir=auto]'],
  ['dir="ltr"', '<p dir="ltr">x</p>', 'p[dir=ltr]'],
  ['dir="auto"', '<p dir="auto">x</p>', 'p[dir=auto]'],
  ['an empty dir', '<p dir="">x</p>', 'p[dir=]'],
  ['an invalid value', '<p dir="x">x</p>', 'p[dir=x]'],
  ['rtl with a space before it, which DOMPurify trims', '<p dir=" rtl">x</p>', 'p[dir=auto]'],
  ['an upper-case attribute name', '<p DIR="rtl">x</p>', 'p[dir=auto]'],
  [
    'dir nested in dir',
    '<div dir="rtl"><p dir="ltr">a <span dir="rtl">b</span> <span dir="auto">c</span></p></div>',
    'div[dir=auto] p[dir=ltr] span[dir=auto] span[dir=auto]',
  ],
  ['dir on a bdi', 'Fix <bdi dir="rtl">x</bdi> first.', 'p bdi[dir=auto]'],
  ['dir on a table cell', '<table><tr><td dir="RTL">x</td></tr></table>', 'table tr td[dir=auto]'],
];

describe('Feature: the dir values untrusted Markdown keeps', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given dir written in each way DIR_VALUE_ROWS lists, when ${entry} renders it, then each element keeps the dir value the row says and its text`, () => {
      const { render } = markdownPage();
      for (const [given, markdown, elements] of DIR_VALUE_ROWS) {
        const container = render(entry, markdown);
        assert.equal(elementsOf(container), elements, given);
        assert.match(container.textContent, /^(?:x|a b c|Fix x first\.)\n?$/, given);
      }
    });
  }
});

/*
 * Honest right-to-left text: the rendering proof's honest-rtl-* rows (RTL_HONEST_ROWS in
 * helpers/render-proof/fixtures.cjs, where they are described), each written as raw HTML exactly
 * as the proof writes it without its id. HONEST_RTL_KEPT says, by row, the exact text the
 * container shows and its elements with their dir values (elementsOf). The letters come from the
 * fixtures' RTL_WORDS, built from their numbers. The right-to-left mark an author's editor writes
 * between words is shown as its marker, <U+200F>, like every bidi control character.
 */
const PROOF_FIXTURES = require('./helpers/render-proof/fixtures.cjs');
const HONEST_RTL_KEPT = (() => {
  const { file, lines, version, arabicFile, arabicLine } = PROOF_FIXTURES.RTL_WORDS;
  return {
    'hebrew-path': [`${file} src/app.js ${lines}`, 'p'],
    'hebrew-pair': [`${lines} 1 - 2 ${file}`, 'p'],
    'hebrew-range': [`${version} 2.17.0 - 2.17.1 ${file}`, 'p'],
    'hebrew-rtl-path': [`${file} src/app.js ${lines}`, 'p[dir=auto]'],
    'hebrew-rtl-pair': [`${lines} 1 - 2 ${file}`, 'p[dir=auto]'],
    'hebrew-rtl-range': [`${version} 2.17.0 - 2.17.1 ${file}`, 'p[dir=auto]'],
    'arabic-path': [`${arabicFile} src/app.js ${arabicLine}`, 'p'],
    'arabic-rtl-pair': [`${arabicLine} 1 - 2 ${arabicFile}`, 'p[dir=auto]'],
    'hebrew-mark': [`${file} src/app.js<U+200F>.`, 'p[dir=auto]'],
    'arabic-mark': [`${arabicLine} 1 - 2<U+200F> ${arabicFile}`, 'p'],
    list: [`${file} src/app.js${lines} 1 - 2`, 'ul[dir=auto] li li'],
    table: [`${file}src/app.js`, 'table[dir=auto] tr td td'],
    'latin-first': [`CVE-2024-1234 ${file} src/app.js`, 'p[dir=auto]'],
    'latin-list': [`src/app.js ${file}1 - 2 ${lines}`, 'ul[dir=auto] li li'],
    'latin-table': [`src/app.js${file}`, 'table[dir=auto] tr td td'],
  };
})();

describe('Feature: honest right-to-left text in untrusted Markdown', () => {
  it('Scenario: Given the honest right-to-left rows of the rendering proof, when their names are listed, then HONEST_RTL_KEPT pins every one and no other', () => {
    assert.deepEqual(
      PROOF_FIXTURES.RTL_HONEST_ROWS.map(([name]) => name),
      Object.keys(HONEST_RTL_KEPT),
    );
  });

  for (const entry of ENTRIES) {
    it(`Scenario: Given Hebrew and Arabic words around a path, a pair of numbers and a version range, with and without dir="rtl", with a mark between words, and in a list and a table, when ${entry} renders each, then the page holds exactly the text and the elements with their dir values that HONEST_RTL_KEPT pins`, () => {
      const { render } = markdownPage();
      for (const [name, tag, dir, content] of PROOF_FIXTURES.RTL_HONEST_ROWS) {
        const written = dir ? ` dir="${dir}"` : '';
        const container = render(entry, `<${tag}${written}>${content}</${tag}>`);
        const [text, elements] = HONEST_RTL_KEPT[name];
        assert.equal(container.textContent, text, name);
        assert.equal(elementsOf(container), elements, name);
      }
    });
  }
});

/*
 * Every tag and attribute DOMPurify knows, through both entry points with the stand-in. This
 * checks that the stand-in and the kernel's passes obey the lists; the real DOMPurify is checked
 * by the rendering proof's sweep-* rows in Chromium (render:check), which hold the same names.
 */
describe('Feature: in the fake DOM, nothing outside the kernel lists survives', () => {
  for (const entry of ENTRIES) {
    it(`Scenario: Given every tag DOMPurify knows (html, svg, svg filters and mathMl), each written as <p>a<TAG>b</TAG>c</p>, when ${entry} renders it, then the tag reaches the DOM only if ALLOWED_TAGS names it, and its text stays unless DOMPurify's FORBID_CONTENTS drops it`, () => {
      const { render, DOMPurify } = markdownPage();
      render(entry, 'x');
      const allowed = new Set(DOMPurify.calls[0].config.ALLOWED_TAGS);
      const { forbidContents } = purifyAllowlists();
      for (const tag of sweepMarkup().swept.tags) {
        const container = render(entry, `<p>a<${tag}>b</${tag}>c</p>`);
        const kept = container.querySelector(tag) !== null;
        assert.equal(kept, allowed.has(tag), tag);
        if (!kept && !forbidContents.includes(tag)) assert.match(container.textContent, /b/, tag);
      }
    });

    it(`Scenario: Given every attribute DOMPurify knows (html, svg, mathMl and xml) plus aria-*, data-*, event handlers and style, each on a span and on a table cell, when ${entry} renders it, then it reaches the DOM only if ALLOWED_ATTR names it, and then with the value as written (class only as language-<word> on code, so never here; id prefixed user-content-), and the text stays`, () => {
      const { render, DOMPurify } = markdownPage();
      render(entry, 'x');
      const allowed = new Set(DOMPurify.calls[0].config.ALLOWED_ATTR);
      for (const name of sweepMarkup().swept.attributes) {
        const markup = `<p><span ${name}="v">s</span></p><table><tr><td ${name}="v">t</td></tr></table>`;
        const container = render(entry, markup);
        for (const tag of ['span', 'td']) {
          const element = container.querySelector(tag);
          // Refused, or class off code: gone. id: prefixed. Any other allowed name: as written.
          const expected =
            !allowed.has(name) || name === 'class' ? null : name === 'id' ? 'user-content-v' : 'v';
          assert.equal(element.getAttribute(name), expected, `${tag} ${name}`);
        }
        assert.equal(container.textContent.replace(/\s/g, ''), 'st', name);
      }
    });
  }
});

// ---------------------------------------------------------------------------------------------
// The stand-in itself
// ---------------------------------------------------------------------------------------------

describe('Feature: the DOMPurify stand-in models an allow-list as DOMPurify does', () => {
  const allowList = (tags, attributes, extra = {}) => ({
    ALLOWED_TAGS: tags,
    ALLOWED_ATTR: attributes,
    ...extra,
  });

  it('Scenario: Given ALLOWED_TAGS p and ALLOWED_ATTR title, when a paragraph with a title, a class and a u inside it is sanitised, then only the paragraph, its title and the text stay', () => {
    const { sanitize } = purifyStandIn();
    assert.equal(
      sanitize('<p title=t class=c><u>x</u></p>', allowList(['p'], ['title'])),
      '<p title="t">x</p>',
    );
  });

  it('Scenario: Given ALLOWED_TAGS with table but without tbody, when a table with a tbody is sanitised, then the tbody stays, as DOMPurify adds it to an allowed table, even when FORBID_TAGS names it', () => {
    const { sanitize } = purifyStandIn();
    const table = '<table><tbody><tr><td>x</td></tr></tbody></table>';
    assert.equal(sanitize(table, allowList(['table', 'tr', 'td'], [])), table);
    const forbidden = allowList(['table', 'tr', 'td'], [], { FORBID_TAGS: ['tbody'] });
    assert.equal(sanitize(table, forbidden), table);
  });

  it("Scenario: Given ALLOWED_TAGS without thead, when a table with a header is sanitised, then the thead goes with its cells and their text, as DOMPurify's FORBID_CONTENTS drops a thead's content, while a removed tr keeps its cells", () => {
    const { sanitize } = purifyStandIn();
    const table =
      '<table><thead><tr><th>head</th></tr></thead><tbody><tr><td>x</td></tr></tbody></table>';
    assert.equal(
      sanitize(table, allowList(['table', 'tbody', 'tr', 'th', 'td'], [])),
      '<table><tbody><tr><td>x</td></tr></tbody></table>',
    );
    assert.equal(
      sanitize('<table><tr><td>x</td></tr></table>', allowList(['table', 'td'], [])),
      '<table><td>x</td></table>',
    );
  });

  it('Scenario: Given an allow-list, when data-* and aria-* attributes are sanitised, then each stays unless ALLOW_DATA_ATTR or ALLOW_ARIA_ATTR is false, since DOMPurify checks both before the allow-list, and FORBID_TAGS still removes an allowed tag', () => {
    const { sanitize } = purifyStandIn();
    const span = '<span data-tip="t" aria-label="l">x</span>';
    assert.equal(sanitize(span, allowList(['span'], [])), span);
    const closed = allowList(['span'], [], { ALLOW_DATA_ATTR: false, ALLOW_ARIA_ATTR: false });
    assert.equal(sanitize(span, closed), '<span>x</span>');
    assert.equal(sanitize(span, allowList(['span'], [], { FORBID_TAGS: ['span'] })), 'x');
  });

  it('Scenario: Given a configuration with USE_PROFILES and ALLOWED_TAGS together, or with neither, when it is sanitised, then the stand-in throws, since DOMPurify then ignores the allow-list with only a console warning', () => {
    const { sanitize } = purifyStandIn();
    const both = { USE_PROFILES: { html: true }, ALLOWED_TAGS: ['p'], ALLOWED_ATTR: [] };
    assert.throws(() => sanitize('<p>x</p>', both), /USE_PROFILES overrides ALLOWED_TAGS/);
    assert.throws(() => sanitize('<p>x</p>', {}), /the html profile or an allow-list/);
    assert.throws(() => sanitize('<p>x</p>', { ALLOWED_TAGS: ['p'] }), /ALLOWED_ATTR is a list/);
    assert.equal(sanitize('<p>x</p>', { USE_PROFILES: { html: true } }), '<p>x</p>');
  });
});
