'use strict';

/**
 * The self-test's mutations: each takes a revision's files (Map<path, Buffer>) and returns a new
 * Map with one deliberate change, or throws when its anchor is gone (so a self-test can never pass
 * by mutating nothing). The self-test in cli.cjs states what the proof must report for each.
 */

function text(files, file) {
  const body = files.get(file);
  if (!body) throw new Error(`the self-test needs ${file}`);
  return body.toString('utf8');
}

function replaced(files, file, from, to) {
  const before = text(files, file);
  if (!before.includes(from)) throw new Error(`the self-test anchor is gone from ${file}: ${from}`);
  const copy = new Map(files);
  copy.set(file, Buffer.from(before.replace(from, to)));
  return copy;
}

/** One colour token changed: the canonical page background. */
function changeColour(files) {
  return replaced(files, 'styles.css', '--bg:#101617', '--bg:#101618');
}

/** A colour inside the print-only rules changed. */
function changePrintRule(files) {
  return replaced(
    files,
    'styles.css',
    'body.sk-printing{background:#fff',
    'body.sk-printing{background:#fef',
  );
}

/** styles.css and login.css reformatted by Prettier, nothing else. */
async function formatStylesheets(files) {
  const prettier = require('prettier');
  const copy = new Map(files);
  for (const file of ['styles.css', 'login.css']) {
    copy.set(file, Buffer.from(await prettier.format(text(files, file), { parser: 'css' })));
  }
  return copy;
}

const START_TAG =
  /<([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^\s"'>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)+)(\s*\/?)>/g;
const ATTRIBUTE = /\s+([^\s"'>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)/g;

/** Every attribute of every start tag on a line of its own (what a markup formatter does). */
function splitAttributes(html) {
  return html.replace(START_TAG, (_tag, name, attributes, end) => {
    const parts = [...attributes.matchAll(ATTRIBUTE)].map(match => match[1]);
    return `<${name}\n    ${parts.join('\n    ')}${end.trim() ? ' /' : ''}\n  >`;
  });
}

function splitAttributesOfPages(files) {
  const copy = new Map(files);
  for (const file of ['index.html', 'login.html'])
    copy.set(file, Buffer.from(splitAttributes(text(files, file))));
  return copy;
}

/** One space removed from the visible page heading: a rendered whitespace change. */
function removeRenderedSpace(files) {
  return replaced(
    files,
    'index.html',
    'Find it before it ships.<br>',
    'Find it beforeit ships.<br>',
  );
}

/**
 * specialist-workflows.js moved to a new file in the same script slot: the same code runs at the
 * same point, and only the asset list, the request log and the script element change. (Adding a
 * second deferred script instead adds a task between scripts, which can reorder async work: the
 * proof reports that as a DOM difference, correctly.)
 */
function moveScript(files) {
  const copy = replaced(
    files,
    'index.html',
    '<script src="/specialist-workflows.js" defer></script>',
    '<script src="/specialist-workflows-moved.js" defer></script>',
  );
  copy.set('specialist-workflows-moved.js', copy.get('specialist-workflows.js'));
  copy.delete('specialist-workflows.js');
  return copy;
}

/** An inline style attribute, which the CSP (style-src 'self') refuses. */
function addInlineStyle(files) {
  return replaced(
    files,
    'index.html',
    '<h1 id="workbench-title">',
    '<h1 id="workbench-title" style="color:red">',
  );
}

/** safeMarkdown's DOMPurify call bypassed: Markdown reaches innerHTML unsanitized. */
function bypassSanitizer(files) {
  return replaced(
    files,
    'app.js',
    'container.innerHTML = DOMPurify.sanitize(',
    'container.innerHTML = (html => html)(',
  );
}

/** el() writing its text as markup: every plain-text field becomes HTML. */
function textAsMarkup(files) {
  return replaced(
    files,
    'app.js',
    'if (text != null) node.textContent = text;',
    'if (text != null) node.innerHTML = text;',
  );
}

module.exports = {
  changeColour,
  changePrintRule,
  formatStylesheets,
  splitAttributes,
  splitAttributesOfPages,
  removeRenderedSpace,
  moveScript,
  addInlineStyle,
  bypassSanitizer,
  textAsMarkup,
};
