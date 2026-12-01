'use strict';

/**
 * A small CSS reader for the stylesheet pins: it turns a stylesheet into rules with their
 * at-rule context. It knows comments, strings and nested at-rule blocks, which is all the
 * Workbench stylesheets use. Moved verbatim from ui-markup-styles-css-invariants.test.cjs.
 */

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

module.exports = {
  endOfString,
  outsideStrings,
  INSIDE_PARENS,
  LOOSE,
  normalise,
  readDeclarations,
  parseCss,
};
