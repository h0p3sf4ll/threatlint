'use strict';

/**
 * The rendering proof's markup comparison: is a reformatted page the same tree as before? Pure (no
 * browser, no file system), so each rule is unit-tested in render-proof-markup.test.cjs, and cli.cjs
 * runs it on index.html and login.html whenever the two revisions differ.
 *
 * parseMarkup() is a strict parser for the pages this repository writes: every element is closed
 * explicitly, so an end tag that does not close the element open at that point, or an element
 * never closed, fails the parse and names the line instead of being repaired the way a browser
 * would. Text and attribute values are compared with character references decoded, so quote style
 * and entity spelling do not matter, and a doctype by its lower-cased text.
 *
 * compareTrees() requires the same elements in the same order, with the same attributes in the same
 * order, the same text and the same comments (whitespace runs inside text and comments are folded
 * to one space; a no-break space is not whitespace). Whitespace may differ only in a gap between two
 * pieces of content, and only when one side of that gap is a block boundary by default display:
 * a block-level element (BLOCK), or the start or end of an element whose own box holds its content
 * as a block (CONTAINER: block-level and never-rendered elements, the inline-block button, select,
 * meter and progress, and replaced elements whose children are fallback). There CSS with the default
 * white-space never renders the whitespace, because a line box starts or ends at that boundary.
 * Comments and never-rendered elements (UNRENDERED: script, template, datalist and the like) are no
 * boundary: the side of a gap is the nearest content past them, so whitespace beside a datalist in
 * a run of text is whitespace in that run.
 * Each such gap is reported as a site. Everything else is a difference: whitespace between two
 * inline neighbours, any change inside option, output, pre, textarea, title, script or style (EXACT,
 * because the whitespace is kept or a script reads the text as a value), and an
 * element that gains or loses all its child nodes (:empty would change). What author CSS changes
 * (an element made inline-block, white-space: pre-wrap) is for the rendering passes to prove.
 */

const VOID = new Set([
  'area',
  'base',
  'br',
  'col',
  'embed',
  'hr',
  'img',
  'input',
  'link',
  'meta',
  'param',
  'source',
  'track',
  'wbr',
]);
// Content is text up to the matching end tag: raw (no character references) or RCDATA.
const RAW = new Set(['script', 'style']);
const RCDATA = new Set(['textarea', 'title']);
// The HTML parser drops one line feed right after these start tags.
const LEADING_NEWLINE_DROPPED = new Set(['pre', 'textarea', 'listing']);

const BLOCK = new Set([
  // block-level by default
  'html',
  'body',
  'address',
  'article',
  'aside',
  'blockquote',
  'center',
  'dd',
  'details',
  'dialog',
  'dir',
  'div',
  'dl',
  'dt',
  'fieldset',
  'figcaption',
  'figure',
  'footer',
  'form',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'header',
  'hgroup',
  'hr',
  'legend',
  'li',
  'listing',
  'main',
  'menu',
  'nav',
  'ol',
  'optgroup',
  'option',
  'p',
  'plaintext',
  'pre',
  'search',
  'section',
  'summary',
  'table',
  'caption',
  'colgroup',
  'col',
  'thead',
  'tbody',
  'tfoot',
  'tr',
  'td',
  'th',
  'ul',
  'xmp',
]);
// Never rendered (display: none by default). Whitespace inside one is never shown, so each holds
// its content as a container would; but it is no line box boundary: whitespace on either side of
// it collapses into the inline run around it, so neighbour() looks past it.
const UNRENDERED = new Set([
  'head',
  'area',
  'base',
  'datalist',
  'link',
  'meta',
  'noembed',
  'noframes',
  'noscript',
  'param',
  'rp',
  'script',
  'source',
  'style',
  'template',
  'title',
  'track',
]);
const CONTAINER = new Set([
  ...BLOCK,
  ...UNRENDERED,
  '#document',
  'button',
  'select',
  'meter',
  'progress',
  'audio',
  'canvas',
  'iframe',
  'object',
  'video',
]);
// Whitespace kept as written (pre and the like), or text a script reads as a value: option.text,
// textarea.value, output.value (its text content) and document.title.
const EXACT = new Set([
  'option',
  'output',
  'pre',
  'textarea',
  'title',
  'script',
  'style',
  'listing',
  'xmp',
  'plaintext',
]);

const COLLAPSIBLE = /[ \t\n\r\f]+/g;
const NAMED = Object.freeze({
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: String.fromCharCode(0xa0),
});
const START_TAG = /<([a-zA-Z][\w-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/y;
const END_TAG = /<\/([a-zA-Z][\w-]*)[ \t\n\r\f]*>/y;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

/** Character references decoded; an unknown named one is kept as written. */
function decode(text) {
  return text.replace(/&(#[xX][0-9a-fA-F]+|#[0-9]+|[a-zA-Z][a-zA-Z0-9]*);/g, (whole, body) => {
    if (body[0] !== '#') return Object.hasOwn(NAMED, body) ? NAMED[body] : whole;
    const hex = body[1] === 'x' || body[1] === 'X';
    return String.fromCodePoint(Number.parseInt(body.slice(hex ? 2 : 1), hex ? 16 : 10));
  });
}

function fold(text) {
  return text.replace(COLLAPSIBLE, ' ').replace(/^ | $/g, '');
}

function lineCounter(text) {
  const starts = [0];
  for (let index = text.indexOf('\n'); index !== -1; index = text.indexOf('\n', index + 1)) {
    starts.push(index + 1);
  }
  return index => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const middle = (low + high + 1) >> 1;
      if (starts[middle] <= index) low = middle;
      else high = middle - 1;
    }
    return low + 1;
  };
}

function readAttributes(text) {
  return [...text.matchAll(ATTRIBUTE)].map(match => [
    match[1].toLowerCase(),
    decode(match[2] ?? match[3] ?? match[4] ?? ''),
  ]);
}

/**
 * The page as a tree: { type: 'element', name, attributes: [[name, value]], children, line },
 * { type: 'text', value }, { type: 'comment', value } and { type: 'doctype', value } nodes under an
 * element named '#document'. Throws on markup it would have to repair.
 */
function parseMarkup(text) {
  const source = String(text);
  const lower = source.toLowerCase();
  const lineOf = lineCounter(source);
  const root = { type: 'element', name: '#document', attributes: [], children: [], line: 1 };
  const stack = [root];
  const pushText = value => {
    const children = stack.at(-1).children;
    const last = children.at(-1);
    if (last && last.type === 'text') last.value += value;
    else children.push({ type: 'text', value });
  };
  let at = 0;
  while (at < source.length) {
    const open = source.indexOf('<', at);
    if (open === -1) {
      pushText(decode(source.slice(at)));
      break;
    }
    if (open > at) pushText(decode(source.slice(at, open)));
    if (source.startsWith('<!--', open)) {
      const end = source.indexOf('-->', open + 4);
      if (end === -1) throw new Error(`line ${lineOf(open)}: a comment is never closed`);
      stack.at(-1).children.push({ type: 'comment', value: source.slice(open + 4, end) });
      at = end + 3;
      continue;
    }
    if (lower.startsWith('<!doctype', open)) {
      const end = source.indexOf('>', open);
      stack.at(-1).children.push({ type: 'doctype', value: source.slice(open + 2, end) });
      at = end + 1;
      continue;
    }
    END_TAG.lastIndex = open;
    const end = END_TAG.exec(source);
    if (end) {
      const name = end[1].toLowerCase();
      const current = stack.at(-1);
      if (current.name !== name) {
        throw new Error(`line ${lineOf(open)}: </${name}> closes <${current.name}>`);
      }
      stack.pop();
      at = END_TAG.lastIndex;
      continue;
    }
    START_TAG.lastIndex = open;
    const start = START_TAG.exec(source);
    if (!start) {
      pushText('<');
      at = open + 1;
      continue;
    }
    const name = start[1].toLowerCase();
    const element = {
      type: 'element',
      name,
      attributes: readAttributes(start[2]),
      children: [],
      line: lineOf(open),
    };
    stack.at(-1).children.push(element);
    at = START_TAG.lastIndex;
    if (VOID.has(name)) continue;
    if (RAW.has(name) || RCDATA.has(name)) {
      const close = lower.indexOf(`</${name}`, at);
      if (close === -1) throw new Error(`line ${element.line}: <${name}> is never closed`);
      let content = source.slice(at, close);
      if (RCDATA.has(name)) content = decode(content);
      if (LEADING_NEWLINE_DROPPED.has(name)) content = content.replace(/^\r?\n/, '');
      if (content) element.children.push({ type: 'text', value: content });
      at = close;
      stack.push(element);
      continue;
    }
    stack.push(element);
  }
  if (stack.length > 1) {
    const open = stack.at(-1);
    throw new Error(`line ${open.line}: <${open.name}> is never closed`);
  }
  for (const element of walk(root)) {
    if (!LEADING_NEWLINE_DROPPED.has(element.name) || element.name === 'textarea') continue;
    const first = element.children[0];
    if (first && first.type === 'text') first.value = first.value.replace(/^\r?\n/, '');
  }
  return root;
}

function* walk(element) {
  yield element;
  for (const child of element.children) if (child.type === 'element') yield* walk(child);
}

function label(element, position) {
  const id = element.attributes.find(([name]) => name === 'id');
  if (id) return `${element.name}#${id[1]}`;
  if (['html', 'head', 'body'].includes(element.name)) return element.name;
  return `${element.name}:nth-child(${position})`;
}

function attributeText(attributes) {
  return attributes.map(([name, value]) => `${name}="${value}"`).join(' ');
}

function exactText(node) {
  if (node.type === 'text') return node.value;
  if (node.type === 'comment') return `<!--${node.value}-->`;
  const inner = node.children.map(exactText).join('');
  return `<${node.name}${node.attributes.length ? ` ${attributeText(node.attributes)}` : ''}>${inner}</${node.name}>`;
}

/** Content items and the whitespace gaps around them: gaps[i] is before contents[i]. */
function layout(children) {
  const contents = [];
  const gaps = [false];
  for (const child of children) {
    if (child.type !== 'text') {
      contents.push(child);
      gaps.push(false);
      continue;
    }
    const core = fold(child.value);
    if (!core) {
      gaps[gaps.length - 1] = true;
      continue;
    }
    if (/^[ \t\n\r\f]/.test(child.value)) gaps[gaps.length - 1] = true;
    contents.push({ type: 'text', value: core });
    gaps.push(/[ \t\n\r\f]$/.test(child.value));
  }
  return { contents, gaps };
}

const isBlock = item => item.type === 'element' && BLOCK.has(item.name);

// The nearest content that takes part in layout: comments and never-rendered elements are skipped.
function neighbour(contents, from, step) {
  for (let index = from; index >= 0 && index < contents.length; index += step) {
    const item = contents[index];
    if (item.type === 'comment') continue;
    if (item.type === 'element' && UNRENDERED.has(item.name)) continue;
    return item;
  }
  return null;
}

function compareChildren(before, after, where, out) {
  if (EXACT.has(before.name)) {
    const was = before.children.map(exactText).join('');
    const now = after.children.map(exactText).join('');
    if (was !== now)
      out.differences.push({ what: 'exact text', path: where, before: was, after: now });
    return;
  }
  if ((before.children.length === 0) !== (after.children.length === 0)) {
    out.differences.push({
      what: 'empty element gains or loses content',
      path: where,
      before: before.children.length,
      after: after.children.length,
    });
    return;
  }
  const a = layout(before.children);
  const b = layout(after.children);
  if (a.contents.length !== b.contents.length) {
    out.differences.push({
      what: 'children',
      path: where,
      before: a.contents.length,
      after: b.contents.length,
    });
    return;
  }
  for (let gap = 0; gap < a.gaps.length; gap++) {
    if (a.gaps[gap] === b.gaps[gap]) continue;
    const left = neighbour(a.contents, gap - 1, -1);
    const right = neighbour(a.contents, gap, 1);
    const edge = CONTAINER.has(before.name);
    if ((left ? isBlock(left) : edge) || (right ? isBlock(right) : edge)) {
      out.sites.push({ path: where, gap, kind: left && right ? 'sibling' : 'edge' });
    } else {
      out.differences.push({
        what: 'whitespace in an inline run',
        path: where,
        gap,
        before: a.gaps[gap],
        after: b.gaps[gap],
      });
    }
  }
  let position = 0;
  for (let index = 0; index < a.contents.length; index++) {
    const x = a.contents[index];
    const y = b.contents[index];
    if (x.type === 'element') position++;
    const here =
      x.type === 'element' ? `${where ? `${where} > ` : ''}${label(x, position)}` : where;
    if (x.type !== y.type) {
      out.differences.push({ what: 'node', path: here, before: x.type, after: y.type });
    } else if (x.type === 'text') {
      if (x.value !== y.value)
        out.differences.push({ what: 'text', path: here, before: x.value, after: y.value });
    } else if (x.type === 'comment' || x.type === 'doctype') {
      const was = x.type === 'doctype' ? fold(x.value).toLowerCase() : fold(x.value);
      const now = y.type === 'doctype' ? fold(y.value).toLowerCase() : fold(y.value);
      if (was !== now) out.differences.push({ what: x.type, path: here, before: was, after: now });
    } else if (x.name !== y.name) {
      out.differences.push({ what: 'element', path: here, before: x.name, after: y.name });
    } else {
      const was = attributeText(x.attributes);
      const now = attributeText(y.attributes);
      if (was !== now)
        out.differences.push({ what: 'attributes', path: here, before: was, after: now });
      compareChildren(x, y, here, out);
    }
  }
}

/** { differences: [{ what, path, before, after }], sites: [{ path, gap, kind }] }. */
function compareTrees(before, after) {
  const out = { differences: [], sites: [] };
  compareChildren(before, after, '', out);
  return out;
}

function compareMarkup(before, after) {
  return compareTrees(parseMarkup(before), parseMarkup(after));
}

module.exports = { parseMarkup, compareTrees, compareMarkup, BLOCK, UNRENDERED, CONTAINER, EXACT };
