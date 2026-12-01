'use strict';

/**
 * A small CSS reader for the stylesheet pins: it turns a stylesheet into rules with their
 * at-rule context. It knows comments, strings and nested at-rule blocks, which is all the
 * Workbench stylesheets use. It reads the compact form the sheets were written in and the form
 * Prettier writes as the same rules, so the pins hold before and after a reformat.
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

/**
 * Applies `edit` to the text outside quoted strings, so string contents are never rewritten.
 * `quoted`, when given, may change the delimiters of each string (never its content).
 */
function outsideStrings(text, edit, quoted = part => part) {
  const parts = text.split(/("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')/);
  return parts.map((part, index) => (index % 2 ? quoted(part) : edit(part))).join('');
}

/**
 * A single-quoted string written with double quotes, as Prettier writes CSS strings: only when
 * its content holds no quote and no escape, so the content stays byte for byte the same.
 */
function doubleQuoted(string) {
  const content = string.slice(1, -1);
  return string[0] === "'" && !/["'\\]/.test(content) ? `"${content}"` : string;
}

// Whitespace a formatter may add or remove without changing meaning. A space before ':' is kept
// in selectors, where ".a :hover" and ".a:hover" differ; '+' and '~' only combine selectors.
const INSIDE_PARENS = [
  [/\(\s+/g, '('],
  [/\s+\)/g, ')'],
];
// Prettier's other forms, read as the same: an unquoted attribute value is quoted
// ([type=radio] is [type="radio"]), and a fraction gets its leading zero (.35 is 0.35, -.5px is
// -0.5px). Nothing else is rewritten: hex case, units, trailing zeros and url() stay as written.
const QUOTED_ATTRIBUTE = [/\[([\w-]+)([~^$*|]?=)([^\]"'\s]+)\]/g, '[$1$2"$3"]'];
const LEADING_ZERO = [
  /(^|[^\w.#])(-?)\.(\d)/g,
  (_match, before, sign, digit) => `${before}${sign}0.${digit}`,
];
const LOOSE = {
  selector: [[/\s*([,>+~])\s*/g, '$1'], ...INSIDE_PARENS, QUOTED_ATTRIBUTE],
  prelude: [[/\s*([,:])\s*/g, '$1'], [/^(@[\w-]+)\s+\(/, '$1('], ...INSIDE_PARENS],
  value: [[/\s*,\s*/g, ','], ...INSIDE_PARENS, LEADING_ZERO],
};

/**
 * Collapses whitespace and drops the spaces a formatter such as Prettier changes, and reads
 * Prettier's quoting and leading zeros as the same (see QUOTED_ATTRIBUTE and LEADING_ZERO).
 */
function normalise(text, kind) {
  return outsideStrings(
    text.trim(),
    part =>
      LOOSE[kind].reduce(
        (edited, [pattern, replacement]) => edited.replace(pattern, replacement),
        part.replace(/\s+/g, ' '),
      ),
    doubleQuoted,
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
  doubleQuoted,
  INSIDE_PARENS,
  LOOSE,
  normalise,
  readDeclarations,
  parseCss,
};
