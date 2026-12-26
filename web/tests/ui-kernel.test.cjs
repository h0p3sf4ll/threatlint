'use strict';

// Specifications of web/public/ui-kernel.js, the shared front-end kernel, run against the fake
// DOM: the frozen namespace, the element and button builders, the toast emitter and the two
// named Markdown entry points with their policies.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  loadPublicScript,
  plain,
} = require('./helpers/dom.cjs');
const { HOSTILE_URLS, rowsFor } = require('./helpers/hostile-urls.cjs');
const { KERNEL_SANITIZE_CONFIG } = require('./helpers/markdown-sanitizer.cjs');

const SANITIZE_CONFIG = KERNEL_SANITIZE_CONFIG;
const LINKS = {
  https: 'https://docs.example.test/fix',
  fragment: '#finding-1',
  http: 'http://plain.example.test/',
  script: 'javascript:alert(1)',
  file: 'file:///etc/passwd',
  relative: 'relative/x',
  'protocol-relative': '//evil.test/x',
  upper: 'HTTPS://upper.example.test/',
};
const SANITISED = `<p>${Object.entries(LINKS)
  .map(([name, href]) => `<a href="${href}">${name}</a>`)
  .join('')}</p>`;

// Stands in for the browser's parser: anchors in sanitised markup become child elements.
class MarkupElement extends FakeElement {
  get innerHTML() {
    return super.innerHTML;
  }

  set innerHTML(value) {
    super.innerHTML = value;
    for (const [, attributes, text] of String(value).matchAll(/<a\b([^>]*)>([^<]*)<\/a>/g)) {
      const anchor = this.ownerDocument.createElement('a');
      const href = /\shref="([^"]*)"/.exec(attributes);
      if (href) anchor.setAttribute('href', href[1]);
      anchor.textContent = text;
      this.append(anchor);
    }
  }
}

function libraries() {
  const calls = { parse: [], sanitize: [] };
  return {
    calls,
    marked: {
      parse: (text, options) => {
        calls.parse.push({ text, options });
        return `<p>${text}</p>`;
      },
    },
    DOMPurify: {
      sanitize: (html, config) => {
        calls.sanitize.push({ html, config });
        return SANITISED;
      },
    },
  };
}

// The one sentence the kernel writes with console.warn when Markdown cannot be rendered.
const UNRENDERED = 'ThreatLint could not render this Markdown, so it is shown as plain text.';

/**
 * Loads ui-kernel.js into a fresh page; markdown is { marked, DOMPurify } or nothing. warns holds
 * the arguments of each console.warn call.
 */
function page({ markdown, allowInnerHTML = false } = {}) {
  const document = createDocument({ Element: MarkupElement, allowInnerHTML });
  const window = { ...markdown };
  const warns = [];
  const context = loadPublicScript('ui-kernel.js', {
    document,
    window,
    URL,
    CustomEvent: DetailEvent,
    console: { warn: (...args) => warns.push(args) },
    ...markdown,
  });
  return { document, window, context, warns, kernel: window.ThreatlintKernel };
}

const anchorsOf = container =>
  Object.fromEntries(
    [...container.querySelectorAll('a')].map(anchor => [anchor.textContent, anchor]),
  );

describe('Feature: the kernel is one frozen namespace and nothing else', () => {
  it('Scenario: Given ui-kernel.js loaded into a page, when window is read, then ThreatlintKernel is frozen with exactly el, button, modelName, toast, the two Markdown entry points and the two URL checks, and no other global appears', () => {
    const document = createDocument();
    const window = {};
    const globals = { document, window, CustomEvent: DetailEvent };
    const before = Object.keys(globals).sort();
    const context = loadPublicScript('ui-kernel.js', globals);
    const kernel = window.ThreatlintKernel;
    assert.deepEqual(Object.keys(window), ['ThreatlintKernel']);
    assert.deepEqual(Object.keys(context).sort(), before);
    assert.equal(Object.isFrozen(kernel), true);
    assert.deepEqual(Object.keys(kernel), [
      'el',
      'button',
      'modelName',
      'toast',
      'renderReportMarkdown',
      'renderChatMarkdown',
      'checkedHttpsUrl',
      'checkedPlainHttpsUrl',
    ]);
    assert.equal(Object.hasOwn(kernel, 'fetch'), false);
    assert.throws(() => {
      kernel.el = () => null;
    }, TypeError);
    assert.throws(() => {
      kernel.renderChatMarkdown.policy = {};
    }, TypeError);
  });

  it('Scenario: Given model IDs, when modelName reads them, then a known one has the name a person uses and any other stays as it is', () => {
    const window = {};
    loadPublicScript('ui-kernel.js', { document: createDocument(), window });
    const { modelName } = window.ThreatlintKernel;
    for (const [id, name] of [
      ['claude-opus-5-6', 'Claude Opus 5.6'],
      ['claude-haiku-4-5-20251001', 'Claude Haiku 4.5'],
      ['us.anthropic.claude-opus-5-6-20261101-v1:0', 'Claude Opus 5.6'],
      ['claude-sonnet-5', 'Claude Sonnet 5'],
      ['gpt-6-sol', 'GPT-6 Sol'],
      ['gemini-3-pro', 'Gemini 3 Pro'],
      ['grok-5', 'Grok 5'],
      ['my-claude-deployment', 'my-claude-deployment'],
      ['qwen/qwen3-coder-30b', 'qwen/qwen3-coder-30b'],
      ['', ''],
      [undefined, ''],
    ])
      assert.equal(modelName(id), name, String(id));
  });
});

describe('Feature: el builds an element whose text is only ever text', () => {
  it("Scenario: Given ('p', 'x', 'a<b>'), when el runs with the HTML guard on, then a <p> with class x holds one text node 'a<b>'", () => {
    const { kernel } = page();
    const node = kernel.el('p', 'x', 'a<b>');
    assert.equal(node.tagName, 'P');
    assert.equal(node.className, 'x');
    assert.equal(node.childNodes.length, 1);
    assert.equal(node.childNodes[0].nodeType, 3);
    assert.equal(node.textContent, 'a<b>');
    assert.equal(node.innerHTML, '');
  });

  it("Scenario: Given text null or undefined, then no child; given 0, then '0'; given className '' or undefined, then no class", () => {
    const { kernel } = page();
    assert.equal(kernel.el('span', 'c', null).childNodes.length, 0);
    assert.equal(kernel.el('span', 'c', undefined).childNodes.length, 0);
    assert.equal(kernel.el('span', 'c', 0).textContent, '0');
    assert.equal(kernel.el('span', '', 'x').className, '');
    assert.equal(kernel.el('span', undefined, 'x').className, '');
    assert.equal(kernel.el('span').hasAttribute('class'), false);
  });
});

describe('Feature: button builds a type=button element with an optional accessible name', () => {
  it('Scenario: Given a label, a class, an action and an aria label, when it is clicked, then the action runs once; without an aria label none is set, and no title is ever set', () => {
    const { kernel } = page();
    const clicks = [];
    const named = kernel.button('Remove', 'button small', () => clicks.push('named'), 'Remove x');
    const plainButton = kernel.button('Edit', 'button', () => clicks.push('plain'));
    named.click();
    assert.deepEqual(clicks, ['named']);
    assert.equal(named.tagName, 'BUTTON');
    assert.equal(named.type, 'button');
    assert.equal(named.className, 'button small');
    assert.equal(named.textContent, 'Remove');
    assert.equal(named.getAttribute('aria-label'), 'Remove x');
    assert.equal(plainButton.hasAttribute('aria-label'), false);
    assert.equal(named.hasAttribute('title'), false);
    assert.equal(plainButton.hasAttribute('title'), false);
  });
});

describe('Feature: toast sends the threatlint:toast detail exactly as given', () => {
  it("Scenario: Given ('Saved') and ('Failed', true), when toast runs, then one event each reaches document with own keys message and error, error left undefined and then true", () => {
    const { document, kernel } = page();
    const details = [];
    document.addEventListener('threatlint:toast', event => details.push(event.detail));
    kernel.toast('Saved');
    kernel.toast('Failed', true);
    assert.deepEqual(
      details.map(detail => Object.keys(detail)),
      [
        ['message', 'error'],
        ['message', 'error'],
      ],
    );
    assert.equal(details[0].message, 'Saved');
    assert.equal(details[0].error, undefined);
    assert.deepEqual(plain(details[1]), { message: 'Failed', error: true });
  });
});

describe('Feature: Markdown has one implementation and two named entry points', () => {
  for (const entry of ['renderReportMarkdown', 'renderChatMarkdown']) {
    it(`Scenario: Given no marked or DOMPurify, when ${entry} renders markup, then it is shown as text and innerHTML is never written`, () => {
      const { document, kernel } = page();
      const container = document.createElement('div');
      const hostile = '<img src=x onerror=alert(1)> **bold**';
      kernel[entry](container, hostile);
      assert.equal(container.textContent, hostile);
    });

    it(`Scenario: Given marked and DOMPurify, when ${entry} runs twice, then marked.parse gets the text and gfm without line breaks, and DOMPurify a fresh copy of the fixed configuration each time`, () => {
      const markdown = libraries();
      const { document, kernel } = page({ markdown, allowInnerHTML: true });
      kernel[entry](document.createElement('div'), 42);
      kernel[entry](document.createElement('div'), 'two');
      assert.deepEqual(plain(markdown.calls.parse), [
        { text: '42', options: { gfm: true, breaks: false } },
        { text: 'two', options: { gfm: true, breaks: false } },
      ]);
      assert.deepEqual(plain(markdown.calls.sanitize[0].config), SANITIZE_CONFIG);
      assert.deepEqual(plain(markdown.calls.sanitize[1].config), SANITIZE_CONFIG);
      const [first, second] = markdown.calls.sanitize.map(call => call.config);
      assert.notEqual(first, second);
      assert.notEqual(first.ALLOWED_TAGS, second.ALLOWED_TAGS, 'a fresh tag list each time');
      assert.notEqual(first.ALLOWED_ATTR, second.ALLOWED_ATTR, 'a fresh attribute list each time');
      for (const key of ['USE_PROFILES', 'FORBID_TAGS', 'FORBID_ATTR'])
        assert.equal(key in first, false, `no ${key}: it would override or bypass the allow-list`);
      assert.equal(markdown.calls.sanitize[0].html, '<p>42</p>');
    });
  }

  it('Scenario: Given the same sanitised links, when rendered for a report and for chat, then https links open in a new window without a referrer in both, the # link is kept only for the report, and every other link loses its href', () => {
    const markdown = libraries();
    const { document, kernel } = page({ markdown, allowInnerHTML: true });
    const report = document.createElement('div');
    const chat = document.createElement('div');
    kernel.renderReportMarkdown(report, 'links');
    kernel.renderChatMarkdown(chat, 'links');
    const reportLinks = anchorsOf(report);
    const chatLinks = anchorsOf(chat);
    for (const links of [reportLinks, chatLinks]) {
      assert.equal(links.https.getAttribute('href'), LINKS.https);
      assert.equal(links.https.target, '_blank');
      assert.equal(links.https.rel, 'noopener noreferrer');
      for (const name of ['http', 'script', 'file', 'relative', 'protocol-relative', 'upper']) {
        assert.equal(links[name].getAttribute('href'), null, name);
        assert.equal(links[name].target, '', name);
        assert.equal(links[name].rel, '', name);
      }
    }
    assert.equal(reportLinks.fragment.getAttribute('href'), '#finding-1');
    assert.equal(reportLinks.fragment.target, '');
    assert.equal(reportLinks.fragment.rel, '');
    assert.equal(chatLinks.fragment.getAttribute('href'), null);
  });

  it('Scenario: Given an anchor for every row of the hostile-URL table, when rendered for a report and for chat, then each keeps its href exactly where the table says, unchanged, and only a kept https link opens in a new window', () => {
    const rows = rowsFor('report');
    const markup = `<p>${rows.map((row, index) => `<a href="${row.value}">row-${index}</a>`).join('')}</p>`;
    const markdown = libraries();
    markdown.DOMPurify.sanitize = () => markup;
    const { document, kernel } = page({ markdown, allowInnerHTML: true });
    for (const [entry, column] of [
      ['renderReportMarkdown', 'report'],
      ['renderChatMarkdown', 'chat'],
    ]) {
      const container = document.createElement('div');
      kernel[entry](container, 'links');
      const anchors = anchorsOf(container);
      rows.forEach((row, index) => {
        const anchor = anchors[`row-${index}`];
        const label = `${entry}: ${row.name}`;
        assert.equal(anchor.getAttribute('href'), row[column] ? row.value : null, label);
        const opens = row[column] && row.value.startsWith('https://');
        assert.equal(anchor.target, opens ? '_blank' : '', label);
        assert.equal(anchor.rel, opens ? 'noopener noreferrer' : '', label);
      });
    }
  });

  it('Scenario: Given the two entry points, when their policies are read, then each is a frozen record that carries its name, so a cache of rendered output can key on it', () => {
    const { kernel } = page();
    const report = kernel.renderReportMarkdown.policy;
    const chat = kernel.renderChatMarkdown.policy;
    assert.deepEqual(plain(report), { name: 'report', fragmentLinks: true });
    assert.deepEqual(plain(chat), { name: 'chat', fragmentLinks: false });
    assert.equal(Object.isFrozen(report), true);
    assert.equal(Object.isFrozen(chat), true);
    assert.equal(Object.isFrozen(kernel.renderReportMarkdown), true);
    assert.equal(kernel.renderReportMarkdown.length, 2, 'no third argument: no option to pass');
    assert.equal(kernel.renderChatMarkdown.length, 2);
  });

  for (const entry of ['renderReportMarkdown', 'renderChatMarkdown']) {
    // "> " written 6000 times makes marked overflow its stack. A stand-in throws instead: a real
    // overflow's depth differs by platform and Node version.
    const FAILURES = {
      'marked throws RangeError': markdown => {
        markdown.marked.parse = () => {
          throw new RangeError('Maximum call stack size exceeded');
        };
      },
      'the sanitizer throws': markdown => {
        markdown.DOMPurify.sanitize = () => {
          throw new TypeError('the sanitizer failed on <b>secret</b>');
        };
      },
    };

    it(`Scenario: Given marked or the sanitizer throws, when ${entry} renders, then it returns normally, the container shows the source text as text, and one console.warn carries the fixed sentence and neither the text nor the error`, () => {
      for (const [given, fail] of Object.entries(FAILURES)) {
        const markdown = libraries();
        fail(markdown);
        const { document, kernel, warns } = page({ markdown, allowInnerHTML: true });
        const container = document.createElement('div');
        const source = '> quote with **secret** <b>markup</b>';
        assert.doesNotThrow(() => kernel[entry](container, source), given);
        assert.equal(container.textContent, source, given);
        assert.equal(container.children.length, 0, given);
        assert.equal(container.innerHTML, '', given);
        assert.deepEqual(warns, [[UNRENDERED]], given);
      }
    });

    it(`Scenario: Given a container that already holds markup from an earlier render, when ${entry} renders Markdown that makes marked or the sanitizer throw, then no markup of either render is left and the new source shows as text`, () => {
      for (const [given, fail] of Object.entries(FAILURES)) {
        const markdown = libraries();
        const { document, kernel, warns } = page({ markdown, allowInnerHTML: true });
        const container = document.createElement('div');
        kernel[entry](container, 'links');
        assert.ok(container.querySelectorAll('a').length > 0, `${given}: the first render wrote`);
        fail(markdown);
        kernel[entry](container, 'second');
        assert.equal(container.children.length, 0, given);
        assert.equal(container.innerHTML, '', given);
        assert.equal(container.textContent, 'second', given);
        assert.deepEqual(warns, [[UNRENDERED]], given);
      }
    });

    it(`Scenario: Given one of the kernel's own passes throws after the sanitised write, when ${entry} renders, then the half-written markup is replaced by the source text and one console.warn is written`, () => {
      const markdown = libraries();
      const { document, kernel, warns } = page({ markdown, allowInnerHTML: true });
      const container = document.createElement('div');
      container.querySelectorAll = () => {
        throw new Error('a pass failed');
      };
      assert.doesNotThrow(() => kernel[entry](container, 'links'));
      assert.equal(container.children.length, 0);
      assert.equal(container.innerHTML, '');
      assert.equal(container.textContent, 'links');
      assert.deepEqual(warns, [[UNRENDERED]]);
    });
  }

  it('Scenario: Given marked and DOMPurify installed after ui-kernel.js loaded, when Markdown renders, then it uses them', () => {
    const { document, window, context, kernel } = page({ allowInnerHTML: true });
    const markdown = libraries();
    Object.assign(window, markdown);
    Object.assign(context, markdown);
    kernel.renderChatMarkdown(document.createElement('div'), 'late');
    assert.equal(markdown.calls.parse.length, 1);
    assert.equal(markdown.calls.sanitize.length, 1);
  });
});

describe('Feature: two named URL checks decide which value may become a link target', () => {
  it('Scenario: Given every row of the hostile-URL table, when checkedHttpsUrl and checkedPlainHttpsUrl check it, then each returns exactly the https and plain columns: the normalized href, or the empty string, and nothing throws', () => {
    const { kernel } = page();
    for (const row of HOSTILE_URLS) {
      assert.equal(kernel.checkedHttpsUrl(row.value), row.https, row.name);
      assert.equal(kernel.checkedPlainHttpsUrl(row.value), row.plain, row.name);
    }
  });

  it("Scenario: Given an object whose toString gives an https URL, when it is checked, then it is accepted as today's checks coerce it, with no type guard", () => {
    const { kernel } = page();
    const value = { toString: () => 'https://example.test/x' };
    assert.equal(kernel.checkedHttpsUrl(value), 'https://example.test/x');
    assert.equal(kernel.checkedPlainHttpsUrl(value), 'https://example.test/x');
  });

  it('Scenario: Given a page without document, when the checks run, then they still answer: they use only URL and touch no DOM, storage or network', () => {
    const window = {};
    loadPublicScript('ui-kernel.js', { window, URL });
    const kernel = window.ThreatlintKernel;
    assert.equal(kernel.checkedHttpsUrl('HTTPS://Example.test'), 'https://example.test/');
    assert.equal(kernel.checkedPlainHttpsUrl('https://example.test/?q'), '');
    assert.equal(kernel.checkedHttpsUrl.length, 1);
    assert.equal(kernel.checkedPlainHttpsUrl.length, 1);
  });
});

// The HTML attributes that hold a URL, by the elements on which they do (HTML Living Standard,
// including obsolete ones a browser still honours, such as background).
const URL_ATTRIBUTES = {
  href: ['a', 'area', 'base', 'link'],
  src: ['audio', 'embed', 'frame', 'iframe', 'img', 'input', 'script', 'source', 'track', 'video'],
  srcset: ['img', 'source'],
  poster: ['video'],
  background: ['body', 'table', 'tbody', 'td', 'tfoot', 'th', 'thead', 'tr'],
  action: ['form'],
  formaction: ['button', 'input'],
  cite: ['blockquote', 'del', 'ins', 'q'],
  data: ['object'],
  codebase: ['object'],
  ping: ['a', 'area'],
  longdesc: ['frame', 'iframe', 'img'],
  manifest: ['html'],
};

// Every URL-bearing attribute that survives the kernel's DOMPurify configuration today, and what
// it can make the page do. 'at load' means a request with no user action (img-src and media-src
// 'self' keep it on this origin, where it carries the session); a row that says so is to be
// closed. Relative URLs and http(s) pass DOMPurify's URI check; only <a> goes through the link pass.
const SURVIVING_URL_ATTRIBUTES = {
  'a href': 'on click; judged by the kernel link pass',
  'blockquote cite': 'never requested',
  'del cite': 'never requested',
  'ins cite': 'never requested',
  'q cite': 'never requested',
};

describe('Feature: the URL-bearing attributes Markdown can still carry are listed, as they are', () => {
  it('Scenario: Given the allow-list the kernel passes DOMPurify, when every URL-bearing attribute is matched against it, then the pairs that survive are exactly SURVIVING_URL_ATTRIBUTES', () => {
    const markdown = libraries();
    const { document, kernel } = page({ markdown, allowInnerHTML: true });
    kernel.renderReportMarkdown(document.createElement('div'), 'x');
    const config = markdown.calls.sanitize[0].config;
    for (const key of ['USE_PROFILES', 'FORBID_TAGS', 'FORBID_ATTR'])
      assert.equal(key in config, false, key);
    const surviving = [];
    for (const [attribute, elements] of Object.entries(URL_ATTRIBUTES)) {
      if (!config.ALLOWED_ATTR.includes(attribute)) continue;
      for (const tag of elements) {
        if (config.ALLOWED_TAGS.includes(tag)) surviving.push(`${tag} ${attribute}`);
      }
    }
    assert.deepEqual(surviving.sort(), Object.keys(SURVIVING_URL_ATTRIBUTES).sort());
  });
});

describe('Feature: line breaks off is what marked does anyway', () => {
  it('Scenario: Given a corpus of single newlines, hard breaks, tables, autolinks and inline HTML, when the marked the page loads parses it with gfm and with gfm and breaks false, then the output is byte for byte the same', () => {
    // The file /vendor/marked.js serves (web/tests/helpers/render-proof/site.cjs VENDOR), run as
    // the page runs it: a classic script that sets marked on its global object.
    const file = path.join(__dirname, '..', 'node_modules', 'marked', 'lib', 'marked.umd.js');
    const page = {};
    vm.runInNewContext(fs.readFileSync(file, 'utf8'), page, { filename: file });
    const { marked } = page;
    const backslash = String.fromCharCode(0x5c);
    const corpus = [
      'one line\nthe next line',
      'hard break  \nafter two spaces',
      `backslash break${backslash}\nafter a backslash`,
      '| a | b |\n| - | - |\n| 1 | 2 |',
      'see https://docs.example.test/fix and www.example.test',
      'inline <b>html</b> and <img src=x onerror=alert(1)>',
      '# Heading\n\n- item one\n- item two\n\n```js\nconst x = 1;\n```',
      '> quote\n> continued\n\npara',
    ];
    for (const text of corpus) {
      assert.equal(
        marked.parse(text, { gfm: true, breaks: false }),
        marked.parse(text, { gfm: true }),
        text,
      );
    }
  });
});
