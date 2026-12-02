'use strict';

// The rendering proof's markup comparison (helpers/render-proof/markup.cjs): two versions of a page
// parsed into trees and compared without a browser. Whitespace may differ only where no CSS default
// display can render it; everything else is a difference.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const markup = require('./helpers/render-proof/markup.cjs');

const NBSP = String.fromCharCode(0xa0);
const page = body =>
  `<!doctype html><html><head><title>t</title></head><body>${body}</body></html>`;
const compare = (before, after) => markup.compareMarkup(page(before), page(after));
const whats = result => result.differences.map(difference => difference.what);

describe('Feature: the markup comparison accepts only whitespace no default display renders', () => {
  it('Scenario: Given two identical pages when compared then there are no differences and no whitespace sites', () => {
    const body = '<main id="m"><p class="a">One <b>two</b> three</p><div></div></main>';
    assert.deepEqual(compare(body, body), { differences: [], sites: [] });
  });

  it('Scenario: Given text whose whitespace runs differ only in length when compared then it is equal', () => {
    assert.deepEqual(compare('<p>a  b\n   c</p>', '<p>a b c</p>'), { differences: [], sites: [] });
  });

  it('Scenario: Given a whitespace-only text node added between two div siblings when compared then there is no difference and one site that names the parent and the gap', () => {
    const result = compare(
      '<main id="main"><div>a</div><div>b</div></main>',
      '<main id="main"><div>a</div>\n  <div>b</div></main>',
    );
    assert.deepEqual(result.differences, []);
    assert.deepEqual(result.sites, [{ path: 'html > body > main#main', gap: 1, kind: 'sibling' }]);
  });

  it('Scenario: Given text moved onto its own line inside a block container or a button when compared then each edge is a site and nothing differs', () => {
    const result = compare(
      '<p id="p">Text <a href="#x">link</a></p><button type="button"><span>i</span>Go</button>',
      '<p id="p">\n  Text <a href="#x">link</a>\n</p>\n<button type="button">\n  <span>i</span>Go\n</button>',
    );
    assert.deepEqual(result.differences, []);
    assert.deepEqual(
      result.sites.map(site => `${site.path} ${site.gap} ${site.kind}`),
      [
        'html > body 1 sibling',
        'html > body > p#p 0 edge',
        'html > body > p#p 2 edge',
        'html > body > button:nth-child(2) 0 edge',
        'html > body > button:nth-child(2) 2 edge',
      ],
    );
  });

  it('Scenario: Given whitespace added between two inline siblings, or at the edge of an inline element next to text, when compared then each is a difference', () => {
    assert.deepEqual(
      whats(compare('<p><span>a</span><span>b</span></p>', '<p><span>a</span> <span>b</span></p>')),
      ['whitespace in an inline run'],
    );
    assert.deepEqual(whats(compare('<p>x<label>a</label></p>', '<p>x<label>\n  a</label></p>')), [
      'whitespace in an inline run',
    ]);
  });

  // An element that is never rendered (display: none by default) is no line box boundary: the
  // whitespace on either side of it collapses into the inline run around it.
  it('Scenario: Given whitespace added next to a datalist, template or script that sits between inline neighbours when compared then each is a difference', () => {
    const cases = [
      [
        '<p>See<datalist id="d"></datalist>this</p>',
        '<p>See\n<datalist id="d"></datalist>this</p>',
      ],
      [
        '<p>See<datalist id="d"></datalist>this</p>',
        '<p>See<datalist id="d"></datalist>\nthis</p>',
      ],
      [
        '<p><span>a</span><template></template><span>b</span></p>',
        '<p><span>a</span>\n<template></template><span>b</span></p>',
      ],
      [
        '<p>a<script src="/a.js"></script><b>b</b></p>',
        '<p>a<script src="/a.js"></script>\n<b>b</b></p>',
      ],
      ['<p>a<!-- c --><style></style>b</p>', '<p>a<!-- c -->\n<style></style>b</p>'],
    ];
    for (const [before, after] of cases) {
      assert.deepEqual(whats(compare(before, after)), ['whitespace in an inline run'], after);
    }
  });

  it('Scenario: Given whitespace added next to a script or template that sits between a block and the container edge when compared then each gap is an edge site and nothing differs', () => {
    const result = compare(
      '<div id="d"><p>x</p><script src="/a.js"></script><template></template></div>',
      '<div id="d"><p>x</p>\n<script src="/a.js"></script>\n<template></template>\n</div>',
    );
    assert.deepEqual(result.differences, []);
    assert.deepEqual(
      result.sites.map(site => `${site.path} ${site.gap} ${site.kind}`),
      ['html > body > div#d 1 edge', 'html > body > div#d 2 edge', 'html > body > div#d 3 edge'],
    );
  });

  it('Scenario: Given a no-break space replaced by a space when compared then it is a difference, because a no-break space is not collapsible whitespace', () => {
    assert.deepEqual(whats(compare(`<p>a${NBSP}b</p>`, '<p>a b</p>')), ['text']);
  });

  it('Scenario: Given text, an attribute, attribute order, an element name or a child changed when compared then each is a difference that names the path and both values', () => {
    const cases = [
      ['<p id="x">one</p>', '<p id="x">two</p>', 'text', 'one', 'two'],
      ['<input id="x">', '<input id="x" checked>', 'attributes', 'id="x"', 'id="x" checked=""'],
      ['<input id="x" checked>', '<input id="x">', 'attributes', 'id="x" checked=""', 'id="x"'],
      [
        '<a id="x" href="/a">a</a>',
        '<a id="x" href="/b">a</a>',
        'attributes',
        'id="x" href="/a"',
        'id="x" href="/b"',
      ],
      [
        '<a id="x" rel="r">a</a>',
        '<a rel="r" id="x">a</a>',
        'attributes',
        'id="x" rel="r"',
        'rel="r" id="x"',
      ],
      [
        '<div id="x"><p>a</p></div>',
        '<div id="x"><section>a</section></div>',
        'element',
        'p',
        'section',
      ],
      [
        '<div id="x"><p>a</p><p>b</p></div>',
        '<div id="x"><p>a</p></div>',
        'removed',
        '<p>',
        'null',
      ],
      ['<div id="x"><p>a</p></div>', '<div id="x"><hr><p>a</p></div>', 'added', 'null', '<hr>'],
    ];
    for (const [before, after, what, was, now] of cases) {
      const [difference, ...rest] = compare(before, after).differences;
      assert.deepEqual(rest, [], before);
      assert.equal(difference.what, what, before);
      assert.match(difference.path, /^html > body/, before);
      assert.equal(String(difference.before), was, before);
      assert.equal(String(difference.after), now, before);
    }
  });

  it('Scenario: Given any whitespace change inside option, output, pre, textarea, title, script or style when compared then it is a difference', () => {
    const cases = [
      [
        '<select><option value="a">A b</option></select>',
        '<select><option value="a">\n  A b\n</option></select>',
      ],
      ['<output id="o">Not run yet.</output>', '<output id="o">Not run\n  yet.</output>'],
      ['<pre>a\n b</pre>', '<pre>a\n  b</pre>'],
      ['<textarea id="t">a</textarea>', '<textarea id="t"> a</textarea>'],
      ['<script src="/a.js"></script>', '<script src="/a.js"> </script>'],
      ['<style></style>', '<style>\n</style>'],
    ];
    for (const [before, after] of cases) {
      assert.deepEqual(whats(compare(before, after)), ['exact text'], before);
    }
    const titled = markup.compareMarkup(
      '<!doctype html><html><head><title>A b</title></head><body></body></html>',
      '<!doctype html><html><head><title>\n  A b\n</title></head><body></body></html>',
    );
    assert.deepEqual(whats(titled), ['exact text']);
  });

  it('Scenario: Given an element with no child nodes that gains a whitespace text node when compared then it is a difference, because :empty would stop matching', () => {
    assert.deepEqual(
      whats(compare('<div class="form-error"></div>', '<div class="form-error">\n</div>')),
      ['empty element gains or loses content'],
    );
  });

  it('Scenario: Given a comment reflowed over several lines when compared then it is equal, and a comment removed is a difference', () => {
    assert.deepEqual(
      compare('<div><!-- a b --><p>x</p></div>', '<div><!--\n  a\n  b\n--><p>x</p></div>')
        .differences,
      [],
    );
    assert.deepEqual(whats(compare('<div><!-- a --><p>x</p></div>', '<div><p>x</p></div>')), [
      'removed',
    ]);
  });

  it('Scenario: Given a comment added beside a form whose id, a button class and a text change beneath it when compared then the comment is one added difference and the three changes are still reported', () => {
    const before =
      '<section id="v"><form id="f"><button class="a">Go</button><p>Old text</p></form></section>';
    const after =
      '<section id="v"><!-- prettier-ignore --><form id="g"><button class="b">Go</button><p>New text</p></form></section>';
    assert.deepEqual(compare(before, after).differences, [
      {
        what: 'added',
        path: 'html > body > section#v',
        before: null,
        after: '<!--prettier-ignore-->',
      },
      {
        what: 'attributes',
        path: 'html > body > section#v > form#f',
        before: 'id="f"',
        after: 'id="g"',
      },
      {
        what: 'attributes',
        path: 'html > body > section#v > form#f > button:nth-child(1)',
        before: 'class="a"',
        after: 'class="b"',
      },
      {
        what: 'text',
        path: 'html > body > section#v > form#f > p:nth-child(2)',
        before: 'Old text',
        after: 'New text',
      },
    ]);
  });

  it('Scenario: Given an element added among siblings and a script tag added to head when compared then each is one added difference, a change in a later sibling is still reported and whitespace between paired neighbours is still judged', () => {
    const result = markup.compareMarkup(
      '<!doctype html><html><head><title>t</title></head><body><ul id="u"><li>a</li><li>b</li></ul></body></html>',
      '<!doctype html><html><head><title>t</title><script src="/x.js" defer></script></head><body><ul id="u"><li>a</li><li id="n">new</li><li>b!</li></ul></body></html>',
    );
    assert.deepEqual(
      result.differences.map(entry => [entry.what, entry.path, entry.before, entry.after]),
      [
        ['added', 'html > head > script:nth-child(2)', null, '<script>'],
        ['added', 'html > body > ul#u > li#n', null, '<li#n>'],
        ['text', 'html > body > ul#u > li:nth-child(2)', 'b', 'b!'],
      ],
    );
    assert.deepEqual(
      whats(compare('<p><b>a</b><b>b</b><i>c</i></p>', '<p><b>a</b> <b>b</b><i>c</i><hr></p>')),
      ['whitespace in an inline run', 'added'],
    );
  });

  it('Scenario: Given two lists when they are aligned then items pair by strong key in order, leftovers in a gap pair by weak key, and an item only one side has is unpaired', () => {
    const strong = item => item;
    assert.deepEqual(markup.align(['a', 'b', 'c'], ['a', 'x', 'b', 'c'], strong), [
      [0, 0],
      [null, 1],
      [1, 2],
      [2, 3],
    ]);
    assert.deepEqual(markup.align(['a', 'b'], ['b'], strong), [
      [0, null],
      [1, 0],
    ]);
    const tag = item => item.split('#')[0];
    assert.deepEqual(markup.align(['p', 'div#old', 'p'], ['p', 'div#new', 'p'], strong, tag), [
      [0, 0],
      [1, 1],
      [2, 2],
    ]);
    assert.deepEqual(markup.align([], ['a'], strong), [[null, 0]]);
  });

  it('Scenario: Given a page written two ways that parse alike (doctype case, void slash, quote style, entity form) when compared then it is equal', () => {
    const before =
      "<!DOCTYPE html><html><head><meta charset=utf-8><title>t</title></head><body><img alt='a &amp; b'></body></html>";
    const after =
      '<!doctype html>\n<html>\n  <head>\n    <meta charset="utf-8" />\n    <title>t</title>\n  </head>\n  <body>\n    <img alt="a &#38; b" />\n  </body>\n</html>\n';
    const result = markup.compareMarkup(before, after);
    assert.deepEqual(result.differences, []);
    assert.ok(result.sites.length > 0);
  });

  it('Scenario: Given markup with a mismatched or missing end tag when it is parsed then the parse fails and names the line', () => {
    assert.throws(() => markup.parseMarkup('<div>\n<p>a</div>'), /line 2: <\/div> closes <p>/);
    assert.throws(() => markup.parseMarkup('<div><span>a</span>'), /<div> is never closed/);
  });
});

describe('Feature: the shipped pages compare equal with themselves and with their Prettier output', () => {
  for (const name of ['index.html', 'login.html']) {
    it(`Scenario: Given ${name} as committed when it is compared with itself then there are no differences`, () => {
      const text = fs.readFileSync(path.join(__dirname, '..', 'public', name), 'utf8');
      assert.deepEqual(markup.compareMarkup(text, text), { differences: [], sites: [] });
    });

    // The pages are Prettier's output, so this holds for the installed Prettier; after an upgrade it
    // fails on any tree change the new version would make, before anyone reformats the files.
    it(`Scenario: Given ${name} formatted by Prettier in memory when compared with the page as committed then there are no differences`, async () => {
      const prettier = require('prettier');
      const file = path.join(__dirname, '..', 'public', name);
      const text = fs.readFileSync(file, 'utf8');
      const options = (await prettier.resolveConfig(file)) || {};
      const formatted = await prettier.format(text, { ...options, filepath: file });
      assert.deepEqual(markup.compareMarkup(text, formatted).differences, []);
    });
  }
});
