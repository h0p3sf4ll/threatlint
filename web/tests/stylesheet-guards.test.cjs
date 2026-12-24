'use strict';

/*
 * Feature: the Workbench stylesheets define every custom property they use, and nothing reads
 * them at run time.
 *
 * Static guards over web/public/styles.css, platform.css, controls.css and login.css, read with
 * the CSS reader (helpers/css-reader.cjs). The Workbench page loads all four sheets; login.html
 * loads login.css alone, whose tokens live on .login-page. Removing an unused token or writing a
 * literal as a token is safe only while no public script reads computed styles or custom
 * properties, and while no Workbench page or script puts .login-page on an element: both are
 * pinned here too.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { parseCss, expandTokens } = require('./helpers/css-reader.cjs');

const PUBLIC = path.join(__dirname, '..', 'public');
const WORKBENCH_SHEETS = ['styles.css', 'platform.css', 'controls.css'];
const LOGIN_SHEET = 'login.css';

function readPublic(name) {
  return fs.readFileSync(path.join(PUBLIC, name), 'utf8');
}

/**
 * Custom properties of a set of stylesheets: where each is defined ({ property: [selector] }) and
 * each var() use, with whether it has a fallback.
 */
function customProperties(sheets) {
  const defined = new Map();
  const used = [];
  for (const [file, css] of sheets) {
    for (const rule of parseCss(css).rules) {
      for (const declaration of rule.declarations) {
        if (declaration.property.startsWith('--')) {
          const where = defined.get(declaration.property) || [];
          defined.set(declaration.property, [...where, rule.selector]);
        }
        for (const match of declaration.value.matchAll(/var\((--[\w-]+)\s*(,?)/g)) {
          used.push({ file, name: match[1], fallback: match[2] === ',', selector: rule.selector });
        }
      }
    }
  }
  return { defined, used };
}

/**
 * What a guard finds: var() uses with no definition (a fallback does not excuse it), and
 * definitions no var() uses. scope: the selector every definition must sit on.
 */
function tokenProblems(sheets, scope) {
  const { defined, used } = customProperties(sheets);
  const undefinedUses = [
    ...new Set(used.filter(use => !defined.has(use.name)).map(use => `${use.file} ${use.name}`)),
  ];
  const usedNames = new Set(used.map(use => use.name));
  const unused = [...defined.keys()].filter(name => !usedNames.has(name));
  const misplaced = [...defined]
    .filter(([, selectors]) => selectors.some(selector => selector !== scope))
    .map(([name, selectors]) => `${name} on ${selectors.join(', ')}`);
  return { undefinedUses, unused, misplaced };
}

const sheetsOf = names => names.map(name => [name, readPublic(name)]);

describe('Feature: every custom property the stylesheets use is defined, and every one defined is used', () => {
  it('Scenario: Given a fixture with an undefined, an unused and a misplaced token when guarded then each is named', () => {
    const fixture = [
      ['a.css', ':root{--used:1px;--spare:2px}.a{margin:var(--used);color:var(--missing,red)}'],
      ['b.css', '.b .c{--local:3px;padding:var(--local)}'],
    ];
    assert.deepEqual(tokenProblems(fixture, ':root'), {
      undefinedUses: ['a.css --missing'],
      unused: ['--spare'],
      misplaced: ['--local on .b .c'],
    });
  });

  it('Scenario: Given the Workbench stylesheets when guarded then tokens sit on :root, each is used and each use is defined', () => {
    assert.deepEqual(tokenProblems(sheetsOf(WORKBENCH_SHEETS), ':root'), {
      undefinedUses: [],
      unused: [],
      misplaced: [],
    });
  });

  it('Scenario: Given login.css when guarded on its own then its tokens sit on .login-page, each is used and each use is defined', () => {
    // login.html loads login.css alone, so it must define every token it uses.
    assert.deepEqual(tokenProblems(sheetsOf([LOGIN_SHEET]), '.login-page'), {
      undefinedUses: [],
      unused: [],
      misplaced: [],
    });
  });
});

describe('Feature: a colour repeated on purpose is one token', () => {
  // Each value is written once, on :root; rules name the token. Colours that are equal only by
  // coincidence (chart lines, heat cells, the video play mark) keep their literals on purpose.
  const TOKENS = {
    '--tone-danger-fg': '#f5c2bb',
    '--tone-danger-border': '#96645a',
    '--tone-danger-bg': '#482d28',
    '--tone-warn-border': '#655a3d',
    '--tone-warn-bg': '#332e21',
    '--surface-inset': '#111914',
  };

  it('Scenario: Given styles.css when :root is read then each tone and surface token has its value and its literal appears nowhere else', () => {
    const rules = parseCss(readPublic('styles.css')).rules;
    const root = rules.find(rule => rule.selector === ':root');
    for (const [name, literal] of Object.entries(TOKENS)) {
      const definition = root.declarations.find(declaration => declaration.property === name);
      assert.equal(definition?.value, literal, name);
      // A whole colour only: #482d2840 (with alpha) is another colour.
      const whole = new RegExp(`${literal}(?![0-9a-f])`, 'i');
      for (const [file, css] of sheetsOf([...WORKBENCH_SHEETS, LOGIN_SHEET])) {
        const users = parseCss(css)
          .rules.filter(rule => rule.selector !== ':root')
          .filter(rule => rule.declarations.some(declaration => whole.test(declaration.value)));
        assert.deepEqual(
          users.map(rule => rule.selector),
          [],
          `${file} writes ${literal}`,
        );
      }
      const uses = rules.filter(rule =>
        rule.declarations.some(d => d.value.includes(`var(${name})`)),
      );
      assert.ok(uses.length >= 2, `${name} is used by ${uses.length} rules`);
    }
  });
});

describe('Feature: a token written in place of a literal can be read back as that literal', () => {
  const shape = rules => rules.map(rule => [rule.selector, rule.declarations.map(d => d.value)]);

  it('Scenario: Given a rule using a :root token and the same rule with the literal when expanded then they are equal', () => {
    const tokened = expandTokens(
      [['a.css', ':root{--t:#f5c2bb}.x{color:var(--t);margin:var(--m)}']],
      ['--t'],
    );
    const literal = expandTokens(
      [['a.css', ':root{--t:#f5c2bb}.x{color:#f5c2bb;margin:var(--m)}']],
      ['--t'],
    );
    assert.deepEqual(shape(tokened), shape(literal));
    // Only the names asked for are expanded.
    assert.deepEqual(shape(tokened)[1], ['.x', ['#f5c2bb', 'var(--m)']]);
  });

  it('Scenario: Given a token also defined on .login-page when expanded then rules under that scope take its value', () => {
    const sheets = [
      ['a.css', ':root{--t:#111}.x{color:var(--t)}'],
      [
        'l.css',
        '.login-page{--t:#222}.login-page .y{color:var(--t)}body.login-page{background:var(--t)}',
      ],
    ];
    assert.deepEqual(shape(expandTokens(sheets, ['--t'])).slice(1), [
      ['.x', ['#111']],
      ['.login-page', ['#222']],
      ['.login-page .y', ['#222']],
      ['body.login-page', ['#222']],
    ]);
  });

  it('Scenario: Given a rule only partly under a scope or a token with no definition when expanded then it throws, naming it', () => {
    const mixed = [
      ['a.css', ':root{--t:#111}.login-page{--t:#222}.login-page .y,.z{color:var(--t)}'],
    ];
    assert.throws(
      () => expandTokens(mixed, ['--t']),
      /.login-page .y,.z sits under .login-page only in part/,
    );
    assert.throws(
      () => expandTokens([['a.css', '.x{color:var(--none)}']], ['--none']),
      /--none has no definition/,
    );
  });
});

describe('Feature: nothing at run time depends on how the stylesheets spell a value', () => {
  const scripts = fs
    .readdirSync(PUBLIC)
    .filter(name => name.endsWith('.js'))
    .sort();

  it('Scenario: Given the public scripts when read then none reads computed styles, custom properties or the style sheets', () => {
    assert.ok(scripts.length >= 20);
    for (const name of scripts) {
      assert.doesNotMatch(
        readPublic(name),
        /getComputedStyle|getPropertyValue|styleSheets|cssRules|computedStyleMap/,
        name,
      );
    }
  });

  it('Scenario: Given the Workbench page and its scripts when read then only the desktop login page has .login-page', () => {
    // login.css redefines the tokens on .login-page; no other part of the Workbench may take them.
    const workbench = readPublic('index.html');
    const loaded = [...workbench.matchAll(/<script\b[^>]*\bsrc="\/([\w-]+\.js)"/g)].map(m => m[1]);
    assert.ok(loaded.includes('app.js') && loaded.length >= 20, loaded.join(', '));
    assert.deepEqual(workbench.match(/<[^>]*login-page[^>]*>/g), [
      workbench.match(/<dialog\s+id="desktop-login"[^>]*>/)[0],
    ]);
    for (const name of loaded) assert.doesNotMatch(readPublic(name), /login-page/, name);
    assert.match(readPublic('login.html'), /<body class="login-page">/);
  });
});

describe('Feature: format:check keeps the stylesheets formatted', () => {
  it('Scenario: Given the repository Prettier files when each stylesheet is looked up then it is checked, with double-quoted strings', async () => {
    const prettier = require('prettier');
    const root = path.join(__dirname, '..', '..');
    // The ignore files format:check passes (web/package.json), in its order.
    const ignorePath = [path.join(root, '.gitignore'), path.join(root, '.prettierignore')];
    for (const name of fs.readdirSync(PUBLIC).filter(file => file.endsWith('.css'))) {
      const file = path.join(PUBLIC, name);
      const info = await prettier.getFileInfo(file, { ignorePath });
      assert.deepEqual([name, info.ignored, info.inferredParser], [name, false, 'css']);
      assert.equal((await prettier.resolveConfig(file)).singleQuote, false, name);
      const options = { ...(await prettier.resolveConfig(file)), filepath: file };
      assert.equal(await prettier.check(readPublic(name), options), true, `${name} is formatted`);
    }
    // JavaScript keeps single quotes.
    assert.equal((await prettier.resolveConfig(path.join(PUBLIC, 'app.js'))).singleQuote, true);
  });
});
