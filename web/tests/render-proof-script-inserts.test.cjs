'use strict';

// The static containers a page's scripts insert content into (helpers/render-proof/script-inserts.cjs).
// The markup comparison accepts whitespace a reformat puts at the edge of a block container; this
// spec lists every container where a script later inserts content at such an edge next to inline
// content, and says why that whitespace still never renders. The rendering proof covers what the
// scripts insert at load; this list covers what they insert only after a click.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const markup = require('./helpers/render-proof/markup.cjs');
const inserts = require('./helpers/render-proof/script-inserts.cjs');

const PUBLIC = path.join(__dirname, '..', 'public');
const read = name => fs.readFileSync(path.join(PUBLIC, name), 'utf8');

function analyse(html, scripts) {
  const tree = markup.parseMarkup(html);
  const named = Object.entries(scripts).map(([name, source]) => ({ name, source }));
  return { tree, ...inserts.insertions(tree, named), atRisk: inserts.atRisk(tree, named) };
}
const page = body =>
  `<!doctype html><html><head><title>t</title></head><body>${body}</body></html>`;
const on = (result, label) =>
  result.records.filter(record =>
    record.elements.some(element => inserts.describe(element) === label),
  );

describe('Feature: the insertion analysis finds what scripts insert into static elements', () => {
  it('Scenario: Given a script that appends to $(id) directly and through a const when analysed then both calls are end insertions into that element', () => {
    const result = analyse(page('<div id="x"></div>'), {
      'a.js': [
        'const $ = id => document.getElementById(id);',
        "$('x').append(document.createElement('span'));",
        "function f() { const list = $('x'); list.append('a'); }",
      ].join('\n'),
    });
    assert.deepEqual(
      on(result, 'div#x').map(record => [record.line, record.method, record.side]),
      [
        [2, 'append', 'end'],
        [3, 'append', 'end'],
      ],
    );
    assert.deepEqual(result.unresolved, []);
  });

  it('Scenario: Given prepend, before, after and insertAdjacentHTML when analysed then each names the edge or the parent it inserts into', () => {
    const result = analyse(page('<div id="x"><p id="y">a</p></div>'), {
      'a.js': [
        "document.getElementById('x').prepend('a');",
        "document.getElementById('y').before('b');",
        "document.getElementById('y').after('c');",
        "document.getElementById('x').insertAdjacentHTML('beforeend', '');",
        "document.getElementById('x').insertAdjacentHTML('afterend', '');",
      ].join('\n'),
    });
    assert.deepEqual(
      result.records.map(record => record.side),
      ['start', 'before', 'after', 'end', 'after'],
    );
  });

  it('Scenario: Given a lookup passed to a function or stored in an object when analysed then it escapes, and one only read, toggled or listened to is no insertion', () => {
    const result = analyse(page('<div id="x"></div><div id="y"></div>'), {
      'a.js': [
        'const $ = id => document.getElementById(id);',
        "render($('x'));",
        "const panels = { a: $('x') };",
        "$('y').hidden = true; $('y').textContent = 'a'; $('y').classList.add('b');",
        "$('y').addEventListener('click', () => {}); if ($('y')) {}",
      ].join('\n'),
    });
    assert.deepEqual(
      result.records.map(record => [inserts.describe(record.elements[0]), record.method]),
      [
        ['div#x', 'escapes (CallExpression)'],
        ['div#x', 'escapes (Property)'],
      ],
    );
  });

  it('Scenario: Given an element emptied before an append, a created block inserted, and a link appended then removed when analysed then each record says so', () => {
    const result = analyse(page('<div id="x"></div>'), {
      'a.js': [
        'const $ = id => document.getElementById(id);',
        "function a() { $('x').replaceChildren(); $('x').append('t'); }",
        "function b() { const note = el('p', 'c', 't'); $('x').after(note); }",
        "function c() { const link = el('a'); document.body.append(link); link.click(); link.remove(); }",
      ].join('\n'),
    });
    const [emptied, block, removed] = result.records;
    assert.equal(emptied.emptiedFirst, true);
    assert.equal(block.inserted, 'p');
    assert.equal(block.emptiedFirst, false);
    assert.equal(removed.removedAfter, true);
    assert.equal(inserts.describe(removed.elements[0]), 'body');
  });

  it('Scenario: Given selectors, a template id and a loop over literal ids when analysed then each resolves to the static elements it can name', () => {
    const result = analyse(
      page(
        '<nav class="n"><a href="#a">a</a></nav><section id="view-a"></section><section id="view-b"></section><div id="p"></div><div id="q"></div>',
      ),
      {
        'a.js': [
          "document.querySelector('.n').append('x');",
          "for (const v of ['a']) document.getElementById(`view-${v}`).prepend('y');",
          "for (const id of ['p', 'q']) document.getElementById(id).append('z');",
          "for (const link of document.querySelectorAll('nav.n > a')) link.after('w');",
        ].join('\n'),
      },
    );
    assert.deepEqual(
      result.records.map(record => record.elements.map(inserts.describe).join(' ')),
      ['nav.n', 'section#view-a section#view-b', 'div#p div#q', 'a'],
    );
  });

  it('Scenario: Given a lookup whose id a call computes when it is inserted into then it is listed as unresolved with whether it was emptied first', () => {
    const result = analyse(page('<div id="x"></div>'), {
      'a.js': [
        'const $ = id => document.getElementById(id);',
        "function f(tool) { const node = $(ids.status(tool)); node.replaceChildren(); node.append('a'); }",
        "function g(tool) { $(ids.results(tool)).append('b'); }",
      ].join('\n'),
    });
    assert.deepEqual(
      result.unresolved.map(entry => [entry.lookup, entry.use, entry.emptiedFirst]),
      [
        ['$(ids.status(tool))', 'append', true],
        ['$(ids.results(tool))', 'append', false],
      ],
    );
  });

  it('Scenario: Given whitespace at the end of a paragraph of text that a script appends to when the containers at risk are listed then it is listed, and an empty or block-ended container is not', () => {
    const result = analyse(
      page('<p id="t">\n  Text\n</p><div id="e"></div><div id="b">\n  <p>x</p>\n</div>'),
      {
        'a.js': [
          "document.getElementById('t').append(el('span'));",
          "document.getElementById('e').append(el('span'));",
          "document.getElementById('b').append(el('span'));",
        ].join('\n'),
      },
    );
    assert.deepEqual(
      result.atRisk.map(item => [inserts.describe(item.container), item.edges]),
      [['p#t', { end: 'text "Text"' }]],
    );
  });

  it('Scenario: Given content inserted after a block whose next sibling is whitespace and text, or before a block after a block, when the containers at risk are listed then only the first parent is listed, beside the element', () => {
    const result = analyse(
      page(
        '<div id="c"><p id="y">a</p>\n  text</div><div id="d"><p>a</p>\n  <p id="z">b</p></div>',
      ),
      {
        'a.js': [
          "document.getElementById('y').after(el('span'));",
          "document.getElementById('z').before(el('span'));",
        ].join('\n'),
      },
    );
    assert.deepEqual(
      result.atRisk.map(item => [inserts.describe(item.container), item.edges]),
      [['div#c', { after: 'text "text"' }]],
    );
  });

  it('Scenario: Given a lookup that escapes into a function when the containers at risk are listed then whitespace beside inline content anywhere inside it counts', () => {
    const result = analyse(page('<form id="f"><label>a</label>\n  <input id="i"></form>'), {
      'a.js': "render(document.getElementById('f'));",
    });
    assert.deepEqual(
      result.atRisk.map(item => [inserts.describe(item.container), item.edges]),
      [['form#f', { inside: '<input>' }]],
    );
  });
});

// Why an insertion at a risky edge is safe, when the analysis cannot see it. Each reason is checked
// against the source below.
// Keyed by container, file and method.
const RECORDED = {
  'nav.settings-nav unified-workflows.js append':
    'a flex container at every width (styles.css), so edge whitespace has no box',
  'form#fpreview-form.settings-card.fpreview-form unified-workflows.js escapes (Property)':
    'stored in panels, whose only use sets hidden',
  'form#scanimport-form.settings-card.scanimport-form scan-import.js insertBefore':
    "inserts batchControls()' fieldset before div.settings-actions",
};
// Keyed by file and lookup: every use of that lookup.
const RECORDED_LOOKUPS = {
  'scanners.js document.getElementById(id)':
    'card() names scanner-<tool>-<reference>, never a static id',
};
const RECORDED_UNRESOLVED = {
  'scanners.js append $(ids.results(tool))': 'no static id is <tool>review-results',
};

function reason(item, record) {
  const key = `${inserts.describe(item.container)} ${record.file} ${record.method}`;
  if (RECORDED[key]) return RECORDED[key];
  const lookup = RECORDED_LOOKUPS[`${record.file} ${record.lookup}`];
  if (lookup) return lookup;
  if (record.emptiedFirst) return 'emptied first';
  if (record.removedAfter) return 'removed at once';
  if (record.inserted && markup.BLOCK.has(record.inserted)) return `inserts a ${record.inserted}`;
  return 'UNEXPLAINED';
}

function inventory(name) {
  const html = read(name);
  const tree = markup.parseMarkup(html);
  const scripts = inserts
    .pageScripts(tree)
    .filter(file => !file.startsWith('vendor/'))
    .map(file => ({ name: file, source: read(file) }));
  const lines = inserts.atRisk(tree, scripts).map(item => {
    const edges = Object.entries(item.edges)
      .filter(([, value]) => value)
      .map(([edge, value]) => `${edge} ${value}`)
      .join(', ');
    const why = [
      ...new Set(
        item.insertions.map(record => `${record.file} ${record.method}: ${reason(item, record)}`),
      ),
    ];
    return `${inserts.describe(item.container)} (${edges}) <- ${why.join('; ')}`;
  });
  const { unresolved } = inserts.insertions(tree, scripts);
  const open = [
    ...new Set(
      unresolved.map(entry => {
        const key = `${entry.file} ${entry.use} ${entry.lookup}`;
        const why =
          RECORDED_UNRESOLVED[key] || (entry.emptiedFirst ? 'emptied first' : 'UNEXPLAINED');
        return `${key}: ${why}`;
      }),
    ),
  ];
  return { lines, open };
}

describe('Feature: whitespace at the edge of a static container never renders beside what a script inserts there', () => {
  it('Scenario: Given index.html and the scripts it loads when every container holding edge whitespace next to inline content that a script inserts into at that edge is listed then each is the recorded one, for the recorded reason', () => {
    const { lines, open } = inventory('index.html');
    assert.deepEqual(lines, [
      'body (end <output>) <- sidekick.js append: removed at once; two-shell.js append: removed at once; finding-intelligence.js append: removed at once',
      'p#twoshell-model.small.subtle (end text "Checking your model settings…") <- two-shell.js append: emptied first',
      'form#fpreview-form.settings-card.fpreview-form (start <label>, inside <textarea>) <- unified-workflows.js escapes (Property): stored in panels, whose only use sets hidden',
      "form#scanimport-form.settings-card.scanimport-form (inside <input>) <- scan-import.js insertBefore: inserts batchControls()' fieldset before div.settings-actions",
      'nav.settings-nav (end <button>) <- unified-workflows.js append: a flex container at every width (styles.css), so edge whitespace has no box',
      'p#snow-access-note.field-note.small.subtle (end text "To triage ServiceNow application") <- app.js append: emptied first',
      'form#scanner-post-form (inside <label>) <- scanners.js escapes (ReturnStatement): card() names scanner-<tool>-<reference>, never a static id; scanners.js escapes (CallExpression): card() names scanner-<tool>-<reference>, never a static id',
      'div#scanner-post-reference-row (start <label>, inside <input>) <- scanners.js escapes (ReturnStatement): card() names scanner-<tool>-<reference>, never a static id; scanners.js escapes (CallExpression): card() names scanner-<tool>-<reference>, never a static id',
      'div#scanner-post-url-row (start <label>, inside <input>) <- scanners.js escapes (ReturnStatement): card() names scanner-<tool>-<reference>, never a static id; scanners.js escapes (CallExpression): card() names scanner-<tool>-<reference>, never a static id',
      'button#scanner-post-confirm.button.primary (start text "Confirm and post", end text "Confirm and post") <- scanners.js escapes (ReturnStatement): card() names scanner-<tool>-<reference>, never a static id; scanners.js append: card() names scanner-<tool>-<reference>, never a static id; scanners.js escapes (CallExpression): card() names scanner-<tool>-<reference>, never a static id',
    ]);
    assert.deepEqual(open, [
      'scanners.js append $(ids.status(tool)): emptied first',
      'scanners.js append $(ids.results(tool)): no static id is <tool>review-results',
    ]);
  });

  it('Scenario: Given login.html and the scripts it loads when the same list is made then it is empty', () => {
    assert.deepEqual(inventory('login.html'), { lines: [], open: [] });
  });

  it('Scenario: Given the reasons recorded by hand when they are checked against the stylesheets and scripts then each still holds', () => {
    // .settings-nav: every display it is given is flex or grid.
    const css = ['styles.css', 'platform.css', 'controls.css'].map(read).join('\n');
    const displays = [];
    for (const match of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      const selectors = match[1].split(',').map(selector => selector.trim());
      if (!selectors.includes('.settings-nav')) continue;
      for (const declaration of match[2].matchAll(/(?:^|;)\s*display\s*:\s*([^;]+)/g)) {
        displays.push(declaration[1].trim());
      }
    }
    assert.ok(displays.length > 0);
    assert.ok(
      displays.every(value => value === 'flex' || value === 'grid'),
      displays.join(', '),
    );

    // panels in unified-workflows.js: declared, filled, moved into #unified-triage, and hidden.
    const unified = read('unified-workflows.js');
    assert.deepEqual(
      unified
        .split('\n')
        .filter(line => /\bpanels\b/.test(line))
        .map(line => line.trim()),
      [
        "const panels = { servicenow: $('fpreview-form') };",
        'panels[tool] = document.querySelector(`.scanner-review[data-scanner-tool="${tool}"]`);',
        'root.append(panels[tool]);',
        'for (const [id, panel] of Object.entries(panels)) panel.hidden = id !== value;',
      ],
    );

    // scan-import.js inserts what batchControls() returns: the fieldset it creates first.
    const controls = read('platform-controls.js');
    const batch = controls.slice(controls.indexOf('function batchControls(prefix) {'));
    const body = batch.slice(0, batch.indexOf('\n  }\n'));
    assert.match(body, /^ {4}const box = doc\(\)\.createElement\('fieldset'\);$/m);
    assert.deepEqual(body.match(/^ {4}return .*$/gm), ['    return box;']);
    assert.match(
      read('scan-import.js'),
      /\$\('scanimport-form'\)\.insertBefore\(\s*window\.ThreatlintPlatformControls\.batchControls\('scanimport'\),/,
    );

    // scanners.js card() and ids.results(): each tool is a TOOLS key, and no static id is a card
    // id (scanner-<tool>-<reference>) or a results id (<tool>review-results) for one of them.
    const scanners = read('scanners.js');
    assert.match(scanners, /const id = `scanner-\$\{tool\}-\$\{reference\}`;/);
    assert.match(scanners, /results: tool => `\$\{tool\}review-results`,/);
    const toolLines = scanners.slice(scanners.indexOf('const TOOLS = {')).split('\n').slice(1);
    const tools = toolLines
      .slice(
        0,
        toolLines.findIndex(line => /^ {2}\};/.test(line)),
      )
      .filter(line => /^ {4}[a-z]+: \{/.test(line))
      .map(line => line.trim().split(':')[0]);
    assert.deepEqual(tools, ['dojo', 'sonar']);
    const ids = [...read('index.html').matchAll(/\sid="([^"]+)"/g)].map(match => match[1]);
    for (const tool of tools) {
      assert.deepEqual(
        ids.filter(id => id.startsWith(`scanner-${tool}-`) || id === `${tool}review-results`),
        [],
      );
    }
  });
});
