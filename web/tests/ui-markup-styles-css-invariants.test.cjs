'use strict';

/*
 * Feature: the Workbench stylesheets keep their cascade, hiding and CSP contracts.
 *
 * Characterization pins for web/public/styles.css, login.css, platform.css and controls.css:
 * what sits inside "@layer app" and what is unlayered, the forced-priority declarations, the two
 * hiding mechanisms, guided mode, reduced motion, url() sources, selectors only scripts can match
 * and LF line endings. A small CSS reader (helpers/css-reader.cjs) turns each file into rules
 * with their at-rule context; it knows comments, strings and nested at-rule blocks, which is all
 * these files use.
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

const { parseCss, normalise } = require('./helpers/css-reader.cjs');

const SHEETS = new Map(STYLESHEETS.map(name => [name, parseCss(readPublic(name))]));
const layered = rule => rule.context.some(at => at.startsWith('@layer'));
const inKeyframes = rule => rule.context.some(at => at.startsWith('@keyframes'));
const reducedMotion = rule => rule.context.includes('@media(prefers-reduced-motion:reduce)');

function allRules() {
  return [...SHEETS].flatMap(([file, { rules }]) => rules.map(rule => ({ file, ...rule })));
}

/** The rule for `selector`, written in either form the reader treats as the same. */
function ruleWith(file, selector) {
  const wanted = normalise(selector, 'selector');
  const rule = SHEETS.get(file).rules.find(candidate => candidate.selector === wanted);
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

  it("Scenario: Given Prettier's quoting and leading zeros when read then rules equal the compact form", () => {
    const compact = [
      ".a [aria-disabled=true],a[type='radio']{opacity:.35;margin:-.5px 0 1.25em;content:'!'}",
      ".b{content:'a\"b';background:url(\"data:x,'y'\") #ABC .5em}",
    ].join('\n');
    const pretty = [
      '.a [aria-disabled="true"],',
      'a[type="radio"] {',
      '  opacity: 0.35;',
      '  margin: -0.5px 0 1.25em;',
      '  content: "!";',
      '}',
      '.b {',
      "  content: 'a\"b';",
      '  background: url("data:x,\'y\'") #ABC 0.5em;',
      '}',
    ].join('\n');
    const shape = css => parseCss(css).rules.map(({ line, ...rule }) => rule);
    assert.deepEqual(shape(pretty), shape(compact));
    const [a, b] = shape(compact);
    assert.equal(a.selector, '.a [aria-disabled="true"],a[type="radio"]');
    assert.deepEqual(
      a.declarations.map(declaration => declaration.value),
      ['0.35', '-0.5px 0 1.25em', '"!"'],
    );
    // A string holding a quote keeps its delimiters, and hex case and url() text stay as written.
    assert.deepEqual(
      b.declarations.map(declaration => declaration.value),
      ["'a\"b'", 'url("data:x,\'y\'") #ABC 0.5em'],
    );
    // What Prettier does not do is still a difference: a space before a pseudo-class, a changed
    // number, a changed attribute value.
    assert.notEqual(normalise('.a :hover', 'selector'), normalise('.a:hover', 'selector'));
    assert.notEqual(normalise('1.5px', 'value'), normalise('1.05px', 'value'));
    assert.notEqual(normalise('[a=b]', 'selector'), normalise('[a="c"]', 'selector'));
    assert.equal(ruleWith('styles.css', '.runtime-export-bar [aria-disabled=true]').line > 0, true);
  });

  for (const name of STYLESHEETS) {
    it(`Scenario: Given ${name} laid out by Prettier in memory when read then its rules and statements are unchanged`, async () => {
      const prettier = require('prettier');
      const file = path.join(PUBLIC, name);
      const options = { ...(await prettier.resolveConfig(file)), filepath: file };
      const formatted = await prettier.format(readPublic(name), options);
      const shape = css => {
        const { rules, statements } = parseCss(css);
        return { rules: rules.map(({ line, ...rule }) => rule), statements };
      };
      assert.deepEqual(shape(formatted), shape(readPublic(name)));
    });
  }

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
    for (const prefix of ['fp-action-dialog', 'fp-run', 'review-source', 'sk-card']) {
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
      ['styles.css', false, '.hidden,[hidden]', 'display'],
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

  it('Scenario: Given the .hidden class when compared with .fp-run then the forced class wins', () => {
    const { rules } = SHEETS.get('styles.css');
    const utility = ruleWith('styles.css', '.hidden,[hidden]');
    const none = [{ property: 'display', value: 'none', important: true }];
    assert.deepEqual(utility.declarations, none);
    const run = ruleWith('styles.css', '.fp-run');
    assert.equal(layered(run), false);
    assert.equal(value(run, 'display'), 'flex');
    assert.ok(rules.indexOf(run) > rules.indexOf(utility), '.fp-run comes later, but not forced');
    const card = parseHtml('<section class="fp-run hidden"></section>').children[0];
    assert.deepEqual(outranksHidden(card), []);
    // The forced class makes the old controls.css patch for this one case redundant.
    assert.equal(
      allRules().some(rule => rule.selector.includes('.fp-run.hidden')),
      false,
    );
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

// ── The cascade against the hidden class, element by element ─────────────────────────────────
// A small HTML reader and selector matcher, enough for index.html and the stylesheets: tags,
// ids, classes, attribute selectors, the four combinators, :not/:is/:where, :first-child and
// :last-child. Any other pseudo-class depends on state and is assumed to match, and is named in
// the result; a pseudo-element never matches the element itself.

const VOID_TAGS = new Set(
  'area base br col embed hr img input link meta source track wbr'.split(' '),
);

/** index.html as a tree of { tag, attributes, parent, children }. It has no inline script. */
function parseHtml(html) {
  const root = { tag: '#root', attributes: {}, parent: null, children: [] };
  let current = root;
  const markup = html.replace(/<!--[\s\S]*?-->/g, '');
  for (const [, closing, name, rest] of markup.matchAll(
    /<(\/?)([a-zA-Z][\w-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g,
  )) {
    const tag = name.toLowerCase();
    if (closing) {
      for (let node = current; node !== root; node = node.parent) {
        if (node.tag === tag) {
          current = node.parent;
          break;
        }
      }
      continue;
    }
    const attributes = {};
    for (const [, key, , double, single, bare] of rest.matchAll(
      /([^\s=/]+)(\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g,
    )) {
      attributes[key.toLowerCase()] = double ?? single ?? bare ?? '';
    }
    const node = { tag, attributes, parent: current, children: [] };
    current.children.push(node);
    if (!VOID_TAGS.has(tag) && !/\/\s*$/.test(rest)) current = node;
  }
  return root;
}

const classesOf = node => (node.attributes.class || '').split(/\s+/).filter(Boolean);

function* walk(node) {
  for (const child of node.children) {
    yield child;
    yield* walk(child);
  }
}

/** Splits at a separator outside parentheses and brackets. */
function splitTop(text, separator) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (char === '(' || char === '[') depth += 1;
    else if (char === ')' || char === ']') depth -= 1;
    else if (depth === 0 && separator.test(char)) {
      parts.push(text.slice(start, index));
      start = index + 1;
    }
  }
  parts.push(text.slice(start));
  return parts.map(part => part.trim()).filter(Boolean);
}

/** One complex selector as [{ combinator, compound }], the subject last. */
function parseComplexSelector(text) {
  const steps = [];
  let depth = 0;
  let buffer = '';
  let combinator = null;
  const flush = () => {
    if (buffer) steps.push({ combinator: steps.length ? combinator || ' ' : null, buffer });
    buffer = '';
    combinator = null;
  };
  for (const char of text) {
    if (char === '(' || char === '[') depth += 1;
    if (char === ')' || char === ']') depth -= 1;
    if (depth === 0 && /[>+~\s]/.test(char)) {
      if (buffer) flush();
      if (char !== ' ') combinator = char;
      continue;
    }
    buffer += char;
  }
  flush();
  return steps.map(({ combinator: joined, buffer: compound }) => ({
    combinator: joined,
    simples: [
      ...compound.matchAll(
        /(::?[\w-]+(?:\((?:[^()]|\([^()]*\))*\))?)|(\[[^\]]*\])|([#.][\w-]+)|(\*|[a-zA-Z][\w-]*)/g,
      ),
    ].map(match => match[0]),
  }));
}

function specificityOf(complex) {
  const total = [0, 0, 0];
  const add = part => part.forEach((count, index) => (total[index] += count));
  for (const { simples } of parseComplexSelector(complex)) {
    for (const simple of simples) {
      const args = /^:(?:not|is|has)\((.*)\)$/.exec(simple)?.[1];
      if (args !== undefined) {
        const each = splitTop(args, /,/).map(specificityOf);
        add(each.reduce((best, item) => (compareTuples(item, best) > 0 ? item : best)));
      } else if (simple.startsWith(':where(') || simple === '*') continue;
      else if (simple.startsWith('#')) add([1, 0, 0]);
      else if (simple.startsWith('::')) add([0, 0, 1]);
      else if (/^[.:[]/.test(simple)) add([0, 1, 0]);
      else add([0, 0, 1]);
    }
  }
  return total;
}

function compareTuples(left, right) {
  for (let index = 0; index < left.length; index++) {
    if (left[index] !== right[index]) return left[index] - right[index];
  }
  return 0;
}

const STRUCTURAL = {
  'first-child': node => node.parent.children[0] === node,
  'last-child': node => node.parent.children.at(-1) === node,
};

function matchesSimple(node, simple, assumed) {
  if (simple === '*') return true;
  if (simple.startsWith('::')) return false;
  if (simple.startsWith('#')) return node.attributes.id === simple.slice(1);
  if (simple.startsWith('.')) return classesOf(node).includes(simple.slice(1));
  if (simple.startsWith('[')) {
    const [, name, operator, raw] =
      /^\[\s*([\w-]+)\s*(?:([~^$*|]?=)\s*(.*?))?\s*\]$/.exec(simple) ?? [];
    const actual = node.attributes[name?.toLowerCase()];
    if (actual === undefined) return false;
    if (!operator) return true;
    const expected = raw.replace(/^["']|["']$/g, '');
    if (operator === '=') return actual === expected;
    if (operator === '~=') return actual.split(/\s+/).includes(expected);
    if (operator === '^=') return actual.startsWith(expected);
    if (operator === '$=') return actual.endsWith(expected);
    if (operator === '*=') return actual.includes(expected);
    return actual === expected || actual.startsWith(`${expected}-`);
  }
  if (simple.startsWith(':')) {
    const [, name, args] = /^:([\w-]+)(?:\((.*)\))?$/.exec(simple);
    if (name === 'not') {
      const inner = new Set();
      if (!matchesList(node, args, inner)) return true;
      if (!inner.size) return false;
      assumed.add(`not ${[...inner].join(' ')}`);
      return true;
    }
    if (name === 'is' || name === 'where') return matchesList(node, args, assumed);
    if (name === 'root') return node.tag === 'html';
    if (STRUCTURAL[name]) return STRUCTURAL[name](node);
    assumed.add(`:${name}`);
    return true;
  }
  return node.tag === simple.toLowerCase();
}

function matchesSteps(node, steps, index, assumed) {
  if (!node || node.tag === '#root') return false;
  if (!steps[index].simples.every(simple => matchesSimple(node, simple, assumed))) return false;
  if (index === 0) return true;
  const { combinator } = steps[index];
  const siblings = node.parent.children;
  const before = siblings.slice(0, siblings.indexOf(node));
  if (combinator === '>') return matchesSteps(node.parent, steps, index - 1, assumed);
  if (combinator === '+') return matchesSteps(before.at(-1), steps, index - 1, assumed);
  if (combinator === '~') {
    return before.some(sibling => matchesSteps(sibling, steps, index - 1, assumed));
  }
  for (let ancestor = node.parent; ancestor; ancestor = ancestor.parent) {
    if (matchesSteps(ancestor, steps, index - 1, assumed)) return true;
  }
  return false;
}

/** The highest specificity among the selectors in `list` that match, or null. */
function matchesList(node, list, assumed = new Set()) {
  let best = null;
  for (const complex of splitTop(list, /,/)) {
    const steps = parseComplexSelector(complex);
    const local = new Set();
    if (!matchesSteps(node, steps, steps.length - 1, local)) continue;
    local.forEach(item => assumed.add(item));
    const specificity = specificityOf(complex);
    if (!best || compareTuples(specificity, best) > 0) best = specificity;
  }
  return best;
}

/** Cascade rank of a declaration: importance and layer first, then specificity, then order. */
function rankOf(rule, declaration, specificity, order) {
  const tier = declaration.important ? (layered(rule) ? 4 : 3) : layered(rule) ? 1 : 2;
  return [tier, ...specificity, order];
}

/** Every unlayered and layered display rule that beats .hidden on `node` without hiding it. */
function outranksHidden(node) {
  const ordered = ['styles.css', 'login.css', 'platform.css', 'controls.css'].flatMap(file =>
    SHEETS.get(file).rules.map(rule => ({ file, ...rule })),
  );
  const utility = ordered.findIndex(
    rule => rule.file === 'styles.css' && rule.selector === '.hidden,[hidden]',
  );
  const hiding = ordered[utility].declarations.findLast(item => item.property === 'display');
  const floor = rankOf(ordered[utility], hiding, [0, 1, 0], utility);
  const winners = [];
  ordered.forEach((rule, order) => {
    if (order === utility || inKeyframes(rule)) return;
    const display = rule.declarations.findLast(item => item.property === 'display');
    if (!display || display.value === 'none') return;
    const assumed = new Set();
    const specificity = matchesList(node, rule.selector, assumed);
    if (!specificity) return;
    if (compareTuples(rankOf(rule, display, specificity, order), floor) <= 0) return;
    const where = [rule.file, ...rule.context.filter(at => !at.startsWith('@layer'))];
    const state = assumed.size ? ` (assumes ${[...assumed].sort().join(', ')})` : '';
    winners.push(`${where.join(' ')} ${rule.selector} {display:${display.value}}${state}`);
  });
  return winners;
}

/**
 * Where the scripts add, remove or toggle the hidden class, or create an element with it: a
 * classList call with 'hidden' as any argument, a string literal that holds hidden beside another
 * class, and 'hidden' alone as an argument of the kernel's el, a node builder or button after the
 * first. Not seen: a class built at run time ('hid' + 'den', a variable holding 'hidden'),
 * className = 'hidden' alone, setAttribute('class', ...), or another builder's name.
 */
function hiddenClassSites(sources = publicScripts()) {
  const sites = [];
  for (const [name, source] of sources) {
    for (const [, target] of source.matchAll(
      /([\w$.]+(?:\([^()]*(?:\([^()]*\))?[^()]*\))?)\.classList\.(?:add|remove|toggle)\((?:\s*'[\w-]+'\s*,)*\s*'hidden'/g,
    )) {
      sites.push(`${name}: ${target}`);
    }
    for (const [literal] of source.matchAll(
      /'(?:[\w-]+ )+hidden(?: [\w-]+)*'|'hidden(?: [\w-]+)+'/g,
    )) {
      sites.push(`${name}: ${literal}`);
    }
    for (const [call] of source.matchAll(/\b(?:el|node|button)\([^()]*?,\s*'hidden'\s*[,)]/g)) {
      sites.push(`${name}: ${call}`);
    }
  }
  return [...new Set(sites)].sort();
}

/** Every script in web/public as [file, source], sorted by file. */
function publicScripts() {
  return fs
    .readdirSync(PUBLIC)
    .filter(file => file.endsWith('.js'))
    .sort()
    .map(file => [file, readPublic(file)]);
}

describe('Feature: what outranks the hidden class, element by element', () => {
  it('Scenario: Given the HTML reader and matcher when tried on a fixture then they agree with CSS', () => {
    const tree = parseHtml(
      '<main id="m"><form class="settings-card"><label id="a">A</label>' +
        '<label class="checkbox-label" id="b"><input type="checkbox"></label></form></main>',
    );
    const [label, box] = [...walk(tree)].filter(node => node.tag === 'label');
    const selector = '.settings-card label:not(.checkbox-label)';
    assert.deepEqual(matchesList(label, selector), [0, 2, 1]);
    assert.equal(matchesList(box, selector), null);
    assert.deepEqual(matchesList(label, '#m>form>label:first-child'), [1, 1, 2]);
    assert.deepEqual(matchesList(box, 'label+label'), [0, 0, 2]);
    assert.equal(matchesList(label, 'label+label'), null);
    assert.equal(matchesList(box, 'label~input'), null);
    assert.deepEqual(specificityOf(':where(.a) b::before'), [0, 0, 2]);
    const assumed = new Set();
    assert.deepEqual(matchesList(label, 'label:hover', assumed), [0, 1, 1]);
    assert.deepEqual([...assumed], [':hover']);
  });

  it('Scenario: Given the scripts when read then these are every place the hidden class is set', () => {
    // A new place must be added to the element table below, so its cascade is checked too.
    assert.deepEqual(hiddenClassSites(), [
      "app.js: $('activity-empty')",
      "app.js: $('activity-log')",
      "app.js: $('api-key')",
      "app.js: $('api-key-label')",
      "app.js: $('bedrock-settings')",
      "app.js: $('cancel-run')",
      "app.js: $('cloud-settings')",
      "app.js: $('codex-daybreak-label')",
      "app.js: $('directory-browser')",
      "app.js: $('effort-picker')",
      "app.js: $('fpreview-cancel')",
      "app.js: $('local-settings')",
      "app.js: $('model-picker')",
      "app.js: $('remove-attachment')",
      "app.js: $('toast')",
      'app.js: container',
      "app.js: document.querySelector('.model-manual')",
      "fpreview-run.js: 'fp-run hidden'",
      'fpreview-run.js: section',
      "scan-import.js: $('scanimport-remove')",
      'scanners.js: $(ids.cancel(name))',
      "scanners.js: 'button secondary hidden'",
      "workbench-reports.js: $('finding-filters')",
      "workbench-reports.js: $('report-findings')",
      "workbench-reports.js: $('report-markdown')",
      'workbench-reports.js: $(id)',
    ]);
  });

  it("Scenario: Given synthetic scripts that set the hidden class as a later classList argument or as a lone class argument of el, node or button, when read, then each is a site, and an attribute value 'hidden' is not", () => {
    const sites = hiddenClassSites([
      ['a.js', "box.classList.add('open', 'hidden');"],
      ['b.js', "const tag = el('span', 'hidden', 'text');"],
      ['c.js', "const row = node('li', 'Row', 'hidden');"],
      ['d.js', "button('Stop', 'hidden', stop);"],
      ['e.js', "dot.setAttribute('visibility', 'hidden'); const f = { visibility: 'hidden' };"],
    ]);
    assert.deepEqual(sites, [
      'a.js: box',
      "b.js: el('span', 'hidden',",
      "c.js: node('li', 'Row', 'hidden')",
      "d.js: button('Stop', 'hidden',",
    ]);
  });

  it(
    'Scenario: Given every element that carries the hidden class when the stylesheets are ' +
      'ranked then no display rule outranks it',
    () => {
      const tree = parseHtml(readPublic('index.html'));
      const nodes = [...walk(tree)];
      const byId = id => nodes.find(node => node.attributes.id === id);
      const append = (parent, tag, attributes) => {
        const node = { tag, attributes, parent, children: [] };
        parent.children.push(node);
        return node;
      };
      // fpreview-run.js: root.replaceChildren(section, tasks, avits) inside #fpreview-results.
      const results = byId('fpreview-results');
      results.children = [];
      const run = append(results, 'section', { class: 'fp-run hidden', id: 'fpreview-run' });
      // scanners.js buildReview(container): form > .settings-actions > .input-row > Stop, Start.
      // The DefectDojo instance stands for both: buildReview builds the SonarQube one with the
      // same classes and structure, and no stylesheet rule names a tool, a view id or
      // data-scanner-tool, so the same rules reach both Stop buttons.
      const container = nodes.find(node => node.attributes['data-scanner-tool'] === 'dojo');
      const form = append(container, 'form', {
        class: 'settings-card fpreview-form scanner-review-form',
        id: 'dojoreview-form',
      });
      const actions = append(form, 'div', { class: 'settings-actions' });
      append(actions, 'span', { class: 'small subtle' });
      const row = append(actions, 'div', { class: 'input-row' });
      const stop = append(row, 'button', {
        class: 'button secondary hidden',
        id: 'dojoreview-cancel',
        type: 'button',
      });
      append(row, 'button', { class: 'button primary', id: 'dojoreview-start', type: 'submit' });
      // Each script site's element; the markup's own hidden elements are found below.
      const scripted = [
        ...[
          'activity-empty',
          'activity-log',
          'api-key',
          'api-key-label',
          'bedrock-settings',
          'cancel-run',
          'cloud-settings',
          'codex-daybreak-label',
          'directory-browser',
          'effort-picker',
          'finding-filters',
          'fpreview-cancel',
          'local-settings',
          'model-picker',
          'remove-attachment',
          'report-findings',
          'report-markdown',
          'toast',
          'download-md',
          'download-pdf',
          'download-onepager',
          'scanimport-remove',
        ].map(byId),
        nodes.find(node => classesOf(node).includes('model-manual')),
        run,
        stop,
      ];
      assert.equal(scripted.includes(undefined), false, 'every scripted element is found');
      const marked = nodes.filter(node => classesOf(node).includes('hidden'));
      const elements = [...new Set([...marked, ...scripted])];
      const label = node =>
        node.attributes.id ? `#${node.attributes.id}` : `${node.tag}.${classesOf(node)[0]}`;
      const table = elements
        .map(node => {
          if (!classesOf(node).includes('hidden')) {
            node.attributes.class = [...classesOf(node), 'hidden'].join(' ');
          }
          return [label(node), outranksHidden(node)];
        })
        .sort(([left], [right]) => left.localeCompare(right));
      assert.equal(table.length, 25);
      // .hidden is forced, so no display rule beats it. Before, two rows did: #api-key-label
      // ('.settings-card label:not(.checkbox-label)') and #fpreview-run ('.fp-run').
      assert.deepEqual(
        table.filter(([, winners]) => winners.length),
        [],
      );
    },
  );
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

  // login.html loads only login.css, so the identity buttons need their own reset there.
  it('Scenario: Given unlayered motion when listed then each has its own reset', () => {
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
    assert.deepEqual(unreset, []);
    const reset = SHEETS.get('login.css').rules.filter(reducedMotion);
    assert.deepEqual(
      reset.map(rule => [rule.selector, value(rule, 'transition')]),
      [['.identity-button', 'none']],
    );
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
    ['.fp-status-ok', 'workbench-false-positives.js', 'fp-status-${tone}'],
    ['.fp-status-warn', 'workbench-false-positives.js', 'fp-status-${tone}'],
    ['.scanimport-pill-done', 'scan-import.js', 'scanimport-pill-${status}'],
    ['.scanimport-pill-error', 'scan-import.js', 'scanimport-pill-${status}'],
    // The ServiceNow upload pill of a scan import while queued or uploading, and when not
    // uploaded (its uploaded tone, is-connected, is also in the markup).
    ['.operations-pill.is-running', 'scan-import.js', "tone: 'is-running'"],
    ['.operations-pill.is-failed', 'scan-import.js', "tone: 'is-failed'"],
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
    // The reader writes fractions with their leading zero (styles.css may say .35 or 0.35).
    assert.deepEqual(
      [value(runtime, 'opacity'), value(runtime, 'cursor')],
      ['0.35', 'not-allowed'],
    );
    // The scan import result links to the Findings page instead of offering downloads, so no
    // rule styles a link there.
    assert.equal(
      allRules().some(rule => rule.selector.includes('.scanimport-actions a')),
      false,
    );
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
