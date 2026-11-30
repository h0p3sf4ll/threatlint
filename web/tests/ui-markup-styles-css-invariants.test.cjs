'use strict';

/*
 * Feature: the Workbench stylesheets keep their cascade, hiding and CSP contracts.
 *
 * Characterization pins for web/public/styles.css, login.css, platform.css and controls.css:
 * what sits inside "@layer app" and what is unlayered, the forced-priority declarations, the two
 * hiding mechanisms, guided mode, reduced motion, url() sources, selectors only scripts can match
 * and LF line endings. A small CSS reader below turns each file into rules with their at-rule
 * context; it knows comments, strings and nested at-rule blocks, which is all these files use.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', '..');
const PUBLIC = path.join(__dirname, '..', 'public');
const STYLESHEETS = ['styles.css', 'login.css', 'platform.css', 'controls.css'];

function readPublic(name) {
  return fs.readFileSync(path.join(PUBLIC, name), 'utf8');
}

function endOfString(css, start) {
  const quote = css[start];
  let index = start + 1;
  while (index < css.length && css[index] !== quote) {
    if (css[index] === '\\') index += 1;
    index += 1;
  }
  return index + 1;
}

/** Applies `edit` to the text outside quoted strings, so string contents are never rewritten. */
function outsideStrings(text, edit) {
  const parts = text.split(/("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')/);
  return parts.map((part, index) => (index % 2 ? part : edit(part))).join('');
}

// Whitespace a formatter may add or remove without changing meaning. A space before ':' is kept
// in selectors, where ".a :hover" and ".a:hover" differ; '+' and '~' only combine selectors.
const INSIDE_PARENS = [
  [/\(\s+/g, '('],
  [/\s+\)/g, ')'],
];
const LOOSE = {
  selector: [[/\s*([,>+~])\s*/g, '$1'], ...INSIDE_PARENS],
  prelude: [[/\s*([,:])\s*/g, '$1'], [/^(@[\w-]+)\s+\(/, '$1('], ...INSIDE_PARENS],
  value: [[/\s*,\s*/g, ','], ...INSIDE_PARENS],
};

/** Collapses whitespace and drops the spaces a formatter such as Prettier changes. */
function normalise(text, kind) {
  return outsideStrings(text.trim(), part =>
    LOOSE[kind].reduce(
      (edited, [pattern, replacement]) => edited.replace(pattern, replacement),
      part.replace(/\s+/g, ' '),
    ),
  );
}

function readDeclarations(body) {
  const declarations = [];
  for (const part of body.split(';')) {
    const colon = part.indexOf(':');
    if (colon <= 0) continue;
    const property = part.slice(0, colon).trim().toLowerCase();
    const raw = part.slice(colon + 1).trim();
    const important = /!\s*important$/i.test(raw);
    const value = normalise(raw.replace(/\s*!\s*important$/i, ''), 'value');
    declarations.push({ property, value, important });
  }
  return declarations;
}

/** Rules as { selector, declarations, context: [at-rule preludes], line }, plus statements. */
function parseCss(css) {
  const rules = [];
  const statements = [];
  const context = [];
  let buffer = '';
  let line = 1;
  let startLine = 1;
  let index = 0;
  while (index < css.length) {
    const char = css[index];
    if (css.startsWith('/*', index)) {
      const close = css.indexOf('*/', index + 2);
      const end = close === -1 ? css.length : close + 2;
      line += css.slice(index, end).split('\n').length - 1;
      index = end;
      continue;
    }
    if (char === '"' || char === "'") {
      const end = endOfString(css, index);
      buffer += css.slice(index, end);
      index = end;
      continue;
    }
    if (!buffer.trim() && !/\s/.test(char)) startLine = line;
    if (char === '\n') line += 1;
    if (char === '{') {
      const prelude = buffer.trim();
      buffer = '';
      index += 1;
      if (prelude.startsWith('@')) {
        context.push(normalise(prelude, 'prelude'));
        continue;
      }
      let body = '';
      while (index < css.length && css[index] !== '}') {
        if (css[index] === '"' || css[index] === "'") {
          const end = endOfString(css, index);
          body += css.slice(index, end);
          index = end;
          continue;
        }
        if (css[index] === '\n') line += 1;
        body += css[index];
        index += 1;
      }
      const declarations = readDeclarations(body);
      const selector = normalise(prelude, 'selector');
      rules.push({ selector, declarations, context: [...context], line: startLine });
      index += 1;
      continue;
    }
    if (char === '}') {
      context.pop();
      buffer = '';
      index += 1;
      continue;
    }
    if (char === ';' && buffer.trim().startsWith('@')) {
      statements.push(buffer.trim());
      buffer = '';
      index += 1;
      continue;
    }
    buffer += char;
    index += 1;
  }
  return { rules, statements, context };
}

const SHEETS = new Map(STYLESHEETS.map(name => [name, parseCss(readPublic(name))]));
const layered = rule => rule.context.some(at => at.startsWith('@layer'));
const inKeyframes = rule => rule.context.some(at => at.startsWith('@keyframes'));
const reducedMotion = rule => rule.context.includes('@media(prefers-reduced-motion:reduce)');

function allRules() {
  return [...SHEETS].flatMap(([file, { rules }]) => rules.map(rule => ({ file, ...rule })));
}

function ruleWith(file, selector) {
  const rule = SHEETS.get(file).rules.find(candidate => candidate.selector === selector);
  assert.ok(rule, `${file} has a rule for ${selector}`);
  return rule;
}

function value(rule, property) {
  return rule.declarations.find(declaration => declaration.property === property)?.value;
}

describe('Feature: a CSS reader the cascade pins can rely on', () => {
  it('Scenario: Given nested at-rules, comments and strings when read then context is kept', () => {
    const css = [
      '/* a { b } */',
      '@layer app{',
      '.a{content:"}{";color:red}',
      '@media(max-width:9px){.b{display:none!important}}',
      '}',
      '.c{x:y}',
      '@import url("/x.css");',
    ].join('\n');
    const { rules, statements, context } = parseCss(css);
    const read = rules.map(rule => [rule.selector, rule.context.join('|'), rule.line]);
    assert.deepEqual(read, [
      ['.a', '@layer app', 3],
      ['.b', '@layer app|@media(max-width:9px)', 4],
      ['.c', '', 6],
    ]);
    assert.equal(value(rules[0], 'content'), '"}{"');
    assert.equal(rules[1].declarations[0].important, true);
    assert.deepEqual(statements, ['@import url("/x.css")']);
    assert.deepEqual(context, []);
  });

  it('Scenario: Given Prettier-style spacing when read then rules equal the compact form', () => {
    const compact = [
      '@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important}}',
      '.settings-sections>[hidden],.a+.b~.c{display:none;margin:calc(1px + 2px) 0}',
      '.a :hover{content:"a , b"}',
    ].join('\n');
    const pretty = [
      '@media (prefers-reduced-motion: reduce) {',
      '  *,',
      '  *::before,',
      '  *::after {',
      '    animation: none !important;',
      '  }',
      '}',
      '.settings-sections > [hidden],',
      '.a + .b ~ .c {',
      '  display: none;',
      '  margin: calc( 1px + 2px ) 0;',
      '}',
      '.a :hover {',
      '  content: "a , b";',
      '}',
    ].join('\n');
    const shape = css => parseCss(css).rules.map(({ line, ...rule }) => rule);
    assert.deepEqual(shape(pretty), shape(compact));
    const [motion, hidden, hover] = shape(compact);
    assert.deepEqual(motion.context, ['@media(prefers-reduced-motion:reduce)']);
    const forced = [{ property: 'animation', value: 'none', important: true }];
    assert.deepEqual(motion.declarations, forced);
    assert.equal(hidden.selector, '.settings-sections>[hidden],.a+.b~.c');
    assert.equal(value(hidden, 'margin'), 'calc(1px + 2px) 0');
    // A descendant pseudo-class keeps its space, and string contents are never rewritten.
    assert.equal(hover.selector, '.a :hover');
    assert.equal(value(hover, 'content'), '"a , b"');
  });

  it('Scenario: Given a longhand transition when listed then it counts as motion', () => {
    assert.equal(moves({ property: 'transition-duration', value: '.2s' }), true);
    assert.equal(moves({ property: 'animation-name', value: 'spin' }), true);
    assert.equal(moves({ property: 'transition-duration', value: '0s' }), false);
    assert.equal(moves({ property: 'animation', value: 'none' }), false);
  });

  for (const name of STYLESHEETS) {
    it(`Scenario: Given ${name} when read then every block closes and rules are found`, () => {
      const { rules, context } = SHEETS.get(name);
      assert.deepEqual(context, [], 'no at-rule block left open');
      const css = readPublic(name).replace(/\/\*[\s\S]*?\*\//g, '');
      const blocks = (css.match(/\{/g) ?? []).length;
      const atBlocks = (css.match(/@[a-z-]+[^{;]*\{/g) ?? []).length;
      assert.equal(rules.length, blocks - atBlocks, 'one rule per non-at-rule block');
    });
  }
});

describe('Feature: one cascade layer, with utilities and late rules left unlayered', () => {
  it('Scenario: Given styles.css when read then it opens with the only @layer, named app', () => {
    const at = allRules().flatMap(rule => rule.context.filter(name => name.startsWith('@layer')));
    assert.deepEqual([...new Set(at)], ['@layer app']);
    assert.ok(SHEETS.get('styles.css').rules[0].context.includes('@layer app'));
    for (const name of ['login.css', 'platform.css', 'controls.css']) {
      assert.equal(SHEETS.get(name).rules.some(layered), false, `${name} is unlayered`);
    }
  });

  it('Scenario: Given styles.css when the layer ends then the hiding utility comes first', () => {
    const { rules } = SHEETS.get('styles.css');
    const first = rules.findIndex(rule => !layered(rule));
    assert.equal(rules[first].selector, '.hidden,[hidden]');
    assert.equal(rules.slice(first).some(layered), false, 'nothing re-enters the layer');
    // The late, unlayered tail is large: these blocks beat any layered rule.
    const tail = rules.slice(first).map(rule => rule.selector.split(/[ ,:>.[]/)[1] ?? '');
    for (const prefix of ['servicenow-settings', 'fp-run', 'review-source', 'sk-card']) {
      assert.ok(
        tail.some(selector => selector.startsWith(prefix)),
        `${prefix} is unlayered`,
      );
    }
  });

  it('Scenario: Given every stylesheet when read then it has no @import or @layer', () => {
    for (const [name, { statements }] of SHEETS) assert.deepEqual(statements, [], name);
  });

  it('Scenario: Given every !important when listed then all are unlayered and known', () => {
    // Inside a layer !important would invert precedence, so the set is pinned exactly.
    const important = allRules().flatMap(rule =>
      rule.declarations
        .filter(declaration => declaration.important)
        .map(declaration => [rule.file, layered(rule), rule.selector, declaration.property]),
    );
    assert.deepEqual(important, [
      ['styles.css', false, '.fp-task-avits', 'padding'],
      [
        'styles.css',
        false,
        'body.sk-printing .sidebar,body.sk-printing .topbar,' +
          'body.sk-printing .sk-card,body.sk-printing button',
        'display',
      ],
      ['styles.css', false, '.review-source [hidden]', 'display'],
      ['styles.css', false, '.review-source-status', 'margin'],
      ['styles.css', false, '.design-input-limited', 'border-color'],
      ['styles.css', false, '.settings-sections>[hidden]', 'display'],
      ['styles.css', false, '.management-connection-filters label', 'margin'],
      ['styles.css', false, '.management-connection-filters label', 'font-size'],
      ['login.css', false, '.login-page [hidden]', 'display'],
      ['controls.css', false, '[hidden]', 'display'],
    ]);
  });
});

describe('Feature: hidden elements stay hidden whatever their component display rule', () => {
  it('Scenario: Given controls.css when read then [hidden] is forced to display none', () => {
    const rule = SHEETS.get('controls.css').rules[0];
    assert.equal(rule.selector, '[hidden]');
    assert.equal(layered(rule), false);
    assert.deepEqual(rule.declarations, [{ property: 'display', value: 'none', important: true }]);
  });

  it('Scenario: Given the login page when read then it forces [hidden] on its own', () => {
    // login.html loads only login.css, so controls.css cannot protect the identity buttons.
    const rule = ruleWith('login.css', '.login-page [hidden]');
    assert.deepEqual(rule.declarations, [{ property: 'display', value: 'none', important: true }]);
  });

  // Defect, pinned as it is today: the .hidden class has no forced priority, so a later
  // unlayered display rule of equal specificity (.fp-run{display:flex}) shows a "hidden" run
  // card; controls.css patches that single case.
  it('Scenario: Given the .hidden class when compared with .fp-run then only a patch wins', () => {
    const { rules } = SHEETS.get('styles.css');
    const utility = ruleWith('styles.css', '.hidden,[hidden]');
    const none = [{ property: 'display', value: 'none', important: false }];
    assert.deepEqual(utility.declarations, none);
    const run = ruleWith('styles.css', '.fp-run');
    assert.equal(layered(run), false);
    assert.equal(value(run, 'display'), 'flex');
    assert.ok(rules.indexOf(run) > rules.indexOf(utility), '.fp-run comes later and wins');
    assert.equal(value(ruleWith('controls.css', '.fp-run.hidden'), 'display'), 'none');
  });

  it('Scenario: Given guided mode when read then advanced-only controls hide unlayered', () => {
    const guided = ruleWith('platform.css', 'body[data-experience="guided"] .advanced-only');
    assert.equal(layered(guided), false);
    const none = [{ property: 'display', value: 'none', important: false }];
    assert.deepEqual(guided.declarations, none);
    const advanced = ruleWith('platform.css', 'body[data-experience="advanced"] .guided-only');
    assert.equal(value(advanced, 'display'), 'none');
    // Any forced display on these classes would reveal auto-fix in guided mode.
    const forced = allRules().filter(
      rule =>
        /advanced-only|platform-advanced(?![\w-])/.test(rule.selector) &&
        rule.declarations.some(declaration => declaration.important),
    );
    assert.deepEqual(forced, []);
  });
});

/** Any animation or transition property, shorthand or longhand, that does not switch it off. */
function moves(declaration) {
  return (
    /^(animation|transition)(-|$)/.test(declaration.property) &&
    !/^(none|0m?s|0)$/.test(declaration.value)
  );
}

describe('Feature: reduced motion switches animation off', () => {
  it('Scenario: Given styles.css when read then an unlayered reset stops all motion', () => {
    const { rules } = SHEETS.get('styles.css');
    const reset = rules.find(rule => rule.selector === '*,*::before,*::after');
    assert.ok(reset);
    assert.equal(reducedMotion(reset), true);
    assert.equal(layered(reset), false, 'unlayered, so it beats every rule in @layer app');
    assert.equal(value(reset, 'animation'), 'none');
    assert.equal(value(reset, 'transition'), 'none');
    assert.equal(value(reset, 'scroll-behavior'), 'auto');
  });

  // Defect, pinned as it is today: login.css .identity-button keeps its transition under
  // reduced motion. login.css has no reduced-motion rule, and on the Workbench the unlayered
  // class selector outranks the "*" reset.
  it('Scenario: Given unlayered motion when listed then each has its own reset but one', () => {
    const moving = allRules().filter(
      rule =>
        !layered(rule) &&
        !inKeyframes(rule) &&
        !reducedMotion(rule) &&
        rule.declarations.some(moves),
    );
    const resets = allRules().filter(reducedMotion);
    const unreset = moving.filter(
      rule => !resets.some(reset => reset.file === rule.file && reset.selector === rule.selector),
    );
    assert.deepEqual(
      moving.map(rule => [rule.file, rule.selector]),
      [
        ['styles.css', '.fp-spinner'],
        ['styles.css', '.fp-progress-seg'],
        ['styles.css', '.fp-progress.indeterminate::after'],
        ['login.css', '.identity-button'],
      ],
    );
    assert.deepEqual(
      unreset.map(rule => [rule.file, rule.selector]),
      [['login.css', '.identity-button']],
    );
    assert.equal(SHEETS.get('login.css').rules.some(reducedMotion), false);
  });

  it('Scenario: Given the status pulses when motion is reduced then they stop too', () => {
    const pulses = SHEETS.get('styles.css').rules.find(
      rule =>
        reducedMotion(rule) && layered(rule) && rule.selector.includes('.operations-status.busy'),
    );
    assert.ok(pulses);
    assert.equal(value(pulses, 'animation'), 'none');
  });
});

describe('Feature: stylesheets load nothing the Content-Security-Policy would block', () => {
  it('Scenario: Given every url() when listed then the only one is an inline SVG image', () => {
    const urls = allRules().flatMap(rule =>
      rule.declarations
        .flatMap(declaration => [...declaration.value.matchAll(/url\(\s*(["']?)([^"')]*)/g)])
        .map(match => [rule.file, match[2].slice(0, 26)]),
    );
    // img-src 'self' data: on both servers is what lets this chevron render.
    assert.deepEqual(urls, [['controls.css', 'data:image/svg+xml,%3Csvg ']]);
  });

  it('Scenario: Given every stylesheet when read then none declares a web font', () => {
    for (const [name, { rules }] of SHEETS) {
      const fonts = rules.filter(rule => rule.context.some(at => at.startsWith('@font-face')));
      assert.deepEqual(fonts, [], name);
      assert.doesNotMatch(readPublic(name), /@font-face|@import/, name);
    }
  });

  it('Scenario: Given the public scripts when read then none writes a style attribute', () => {
    // style-src 'self' blocks style attributes, including ones set from script or innerHTML.
    const scripts = fs.readdirSync(PUBLIC).filter(name => name.endsWith('.js'));
    assert.ok(scripts.length >= 20);
    for (const name of scripts) {
      const source = readPublic(name);
      assert.doesNotMatch(source, /setAttribute\(\s*['"`]style['"`]/i, name);
      assert.doesNotMatch(source, /\sstyle=\\?["'`]/, name);
      assert.doesNotMatch(source, /\.style\.cssText\s*=/, name);
    }
  });
});

describe('Feature: selectors only scripts can match are still styled', () => {
  // [selector that must keep a rule, script, the source that builds the matching element]
  const SCRIPT_BUILT = [
    ['.settings-nav a', 'unified-workflows.js', "querySelector('.settings-nav').append(link)"],
    ['.fp-status-ok', 'app.js', 'fp-status-${tone}'],
    ['.fp-status-warn', 'app.js', 'fp-status-${tone}'],
    ['.scanimport-disposition-tp', 'scan-import.js', "'TRUE POSITIVE' ? 'tp'"],
    ['.scanimport-disposition-ambiguous', 'scan-import.js', ": 'ambiguous'}"],
    ['.scanimport-pill-done', 'scan-import.js', 'scanimport-pill-${status}'],
    ['.scanimport-pill-error', 'scan-import.js', 'scanimport-pill-${status}'],
    ['.tone-good', 'two-shell.js', 'tone-${tone}'],
    ['.tone-warn', 'two-shell.js', 'tone-${tone}'],
    ['.tone-bad', 'two-shell.js', 'tone-${tone}'],
    ['.stage-done', 'fpreview-run.js', "complete: 'done'"],
    ['.stage-cancelled', 'fpreview-run.js', "cancelled: 'cancelled'"],
    ['.stage-error', 'fpreview-run.js', "error: 'error'"],
  ];
  for (const [selector, script, built] of SCRIPT_BUILT) {
    it(`Scenario: Given ${script} adds ${selector} when styles are read then a rule exists`, () => {
      assert.ok(readPublic(script).includes(built), `${script} still builds it`);
      if (!selector.includes(' ')) {
        const inMarkup = new RegExp(`class="[^"]*\\b${selector.slice(1)}\\b`);
        assert.doesNotMatch(readPublic('index.html'), inMarkup, 'only a script adds the class');
      }
      const pattern = new RegExp(`${selector.replace(/[.]/g, '\\.')}(?![\\w-])`);
      assert.ok(
        allRules().some(rule => pattern.test(rule.selector)),
        selector,
      );
    });
  }
});

describe('Feature: disabled export links look disabled', () => {
  it('Scenario: Given aria-disabled export links when styled then they read as unavailable', () => {
    const runtime = ruleWith('styles.css', '.runtime-export-bar [aria-disabled=true]');
    assert.deepEqual([value(runtime, 'opacity'), value(runtime, 'cursor')], ['.35', 'not-allowed']);
    const imports = ruleWith('styles.css', '.scanimport-actions a[aria-disabled=true]');
    assert.deepEqual([value(imports, 'opacity'), value(imports, 'cursor')], ['.4', 'not-allowed']);
  });
});

describe('Feature: pages and stylesheets keep LF line endings', () => {
  it('Scenario: Given .gitattributes when read then every text file is LF', () => {
    const attributes = fs.readFileSync(path.join(ROOT, '.gitattributes'), 'utf8');
    assert.match(attributes, /^\* text=auto eol=lf$/m);
  });

  for (const name of [...STYLESHEETS, 'index.html', 'login.html']) {
    it(`Scenario: Given ${name} when its bytes are read then no carriage return appears`, () => {
      const bytes = fs.readFileSync(path.join(PUBLIC, name));
      assert.equal(bytes.includes(0x0d), false);
    });
  }
});
