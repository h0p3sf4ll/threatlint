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

/**
 * One colour token changed: the canonical page background. The anchors of this and the next
 * mutation are patterns, so they survive Prettier's layout of the stylesheet (spaces and lines).
 */
function changeColour(files) {
  return replacedPattern(files, 'styles.css', /--bg:\s*#101617/, '--bg:#101618');
}

/** A colour inside the print-only rules changed. */
function changePrintRule(files) {
  return replacedPattern(
    files,
    'styles.css',
    /body\.sk-printing\s*\{\s*background:\s*#fff/,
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

/** Like replaced(), for a pattern: so an anchor survives a markup formatter's layout. */
function replacedPattern(files, file, pattern, to) {
  const before = text(files, file);
  if (!pattern.test(before))
    throw new Error(`the self-test anchor is gone from ${file}: ${pattern}`);
  const copy = new Map(files);
  copy.set(file, Buffer.from(before.replace(pattern, to)));
  return copy;
}

/** One space removed from the visible page heading: a rendered whitespace change. */
function removeRenderedSpace(files) {
  return replacedPattern(
    files,
    'index.html',
    /Find it before it ships\.<br\s*\/?>/,
    'Find it beforeit ships.<br>',
  );
}

/**
 * A line break and indentation before every section start tag and every section end tag: what a
 * markup formatter adds at block boundaries, which never renders.
 */
function indentSections(files) {
  const copy = replacedPattern(files, 'index.html', /<section\b/g, '\n    <section');
  return replacedPattern(copy, 'index.html', /<\/section>/g, '\n  </section>');
}

/**
 * The space removed between "See" and a code element inside a dialog that is closed at load: a
 * rendered whitespace change only the revealed pass can see.
 */
function joinHiddenRun(files) {
  return replacedPattern(
    files,
    'index.html',
    /See\s+<code>docs\/narration\.md<\/code>/,
    'See<code>docs/narration.md</code>',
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

/** The kernel's Markdown sink skips DOMPurify: Markdown reaches innerHTML unsanitized. */
function bypassSanitizer(files) {
  return replaced(
    files,
    'ui-kernel.js',
    'container.innerHTML = DOMPurify.sanitize(',
    'container.innerHTML = (html => html)(',
  );
}

/** The kernel's el() writing its text as markup: every plain-text field becomes HTML. */
function textAsMarkup(files) {
  return replaced(
    files,
    'ui-kernel.js',
    'if (text != null) node.textContent = String(text);',
    'if (text != null) node.innerHTML = String(text);',
  );
}

// The openers of the kernel's two allow-lists: allowing() adds names right after them, so the lists
// may be laid out in any way and the rest of the file keeps every byte.
const TAGS_ANCHOR = 'const MARKDOWN_TAGS = Object.freeze([';
const ATTRIBUTES_ANCHOR = 'const MARKDOWN_ATTRIBUTES = Object.freeze([';

/**
 * The kernel's allow-lists with names added at their start: tags to MARKDOWN_TAGS, attributes to
 * MARKDOWN_ATTRIBUTES. Throws when an anchor it needs is gone.
 */
function allowing(files, { tags = [], attributes = [] }) {
  const quoted = names => names.map(name => `'${name}', `).join('');
  let copy = files;
  if (tags.length) copy = replaced(copy, 'ui-kernel.js', TAGS_ANCHOR, TAGS_ANCHOR + quoted(tags));
  if (attributes.length) {
    const opened = ATTRIBUTES_ANCHOR + quoted(attributes);
    copy = replaced(copy, 'ui-kernel.js', ATTRIBUTES_ANCHOR, opened);
  }
  return copy;
}

/**
 * The kernel's allow-list with iframe added: the payload's iframe survives, renamed
 * user-content-proof-frame by SANITIZE_NAMED_PROPS (which the kernel already sets), so no id check
 * would recognise it.
 */
function keepRenamedFrame(files) {
  return allowing(files, { tags: ['iframe'] });
}

/**
 * DOMPurify told to allow every URI, and the kernel's link pass removing only an href whose raw
 * text starts with javascript:. The payload's javascript: link written behind a control character
 * and with a tab in the scheme survives both: only a check that reads the scheme as the URL parser
 * does (capture.injections) can see it. The URI rule goes in before ALLOW_ARIA_ATTR, the first key
 * of the configuration after the two allow-lists.
 */
function judgeRawLinkText(files) {
  const copy = replaced(
    files,
    'ui-kernel.js',
    'ALLOW_ARIA_ATTR: false,',
    'ALLOWED_URI_REGEXP: /^/, ALLOW_ARIA_ATTR: false,',
  );
  return replaced(
    copy,
    'ui-kernel.js',
    "} else if (!(policy.fragmentLinks && href.startsWith('#'))) {",
    '} else if (/^\\s*javascript:/i.test(href)) {',
  );
}

/**
 * The kernel's link pass keeps every href (DOMPurify's own URI rule still removes javascript:): the
 * fixtures' plain http link and path on this origin reach the page, which only the scheme check on
 * untrusted markup (capture.injections) sees.
 */
function keepEveryLink(files) {
  return replaced(
    files,
    'ui-kernel.js',
    "} else if (!(policy.fragmentLinks && href.startsWith('#'))) {",
    '} else if (href === null) {',
  );
}

/**
 * The kernel's class pass keeps every class: the fixtures' class rows (hidden, the sidebar's fixed
 * position, a primary button) reach the page with the class they borrow.
 */
function keepEveryClass(files) {
  return replaced(
    files,
    'ui-kernel.js',
    "if (!rendererClass(element)) element.removeAttribute('class');",
    'if (!rendererClass(element)) void element;',
  );
}

/**
 * The kernel's DOMPurify call without SANITIZE_NAMED_PROPS and with name allowed again: the
 * fixtures' id and name rows keep id="detail-footer" (the skill dialog's footer) and
 * name="model-way" (which model-settings.js looks up) as written; SANITIZE_DOM, still on, removes neither.
 * Every row's own mark keeps its id as written too (proof-row-<row>, not
 * user-content-proof-row-<row>), and capture.injections() finds a row by either.
 */
function keepNamesAsWritten(files) {
  const named = allowing(files, { attributes: ['name'] });
  return replacedPattern(named, 'ui-kernel.js', /SANITIZE_NAMED_PROPS: true,/, '');
}

/**
 * The kernel's allow-lists with the hidden, popover and open attributes and the dialog element
 * added: the fixtures' attr-hidden, attr-popover and attr-open rows reach the page with them.
 */
function keepHidingAttributes(files) {
  return allowing(files, {
    tags: ['dialog'],
    attributes: ['hidden', 'popover', 'popovertarget', 'popovertargetaction', 'open'],
  });
}

/**
 * The kernel's allow-lists with the elements whose text the browser hides or that dress as the
 * application's controls (optgroup to font, rp among them) and with color and bgcolor: the
 * fixtures' tag-rp, tag-canvas, tag-font and attr-bgcolor rows reach the page.
 */
function keepBrowserHiddenElements(files) {
  const tags = ['optgroup', 'rp', 'canvas', 'meter', 'progress', 'template', 'marquee', 'font'];
  return allowing(files, { tags, attributes: ['color', 'bgcolor'] });
}

/**
 * The kernel's last pass, which opens every details, does nothing: the fixtures' details-closed
 * row and the 31 sections of the depth-details row stay closed, hiding all but their summaries.
 */
function keepDetailsClosed(files) {
  return replaced(files, 'ui-kernel.js', "details.setAttribute('open', '');", 'void details;');
}

/**
 * The kernel's direction markers write nothing: shownDirectionMarks returns its value unchanged,
 * so the fixtures' bidi-* and direction-* rows keep their bidi control characters in their text
 * and titles, and the browser draws them reordered.
 */
function keepDirectionMarks(files) {
  const opener = 'function shownDirectionMarks(value) {';
  return replaced(files, 'ui-kernel.js', opener, `${opener}\n    return String(value);`);
}

/**
 * The kernel's dir pass writes nothing: dir="rtl" stays, so the fixtures' direction-span-* and
 * direction-block rows are drawn reordered again, and the honest-rtl-latin-* rows right to left.
 */
function keepForcedDirection(files) {
  return replaced(files, 'ui-kernel.js', "element.setAttribute('dir', 'auto');", 'void element;');
}

/**
 * The kernel's allow-list with small, ruby and rt added: the fixtures' size-small row keeps its 30
 * nested small elements, which shrink its text under 8px, and the ruby-nested row keeps its ruby
 * and rt elements.
 */
function keepShrinkingElements(files) {
  return allowing(files, { tags: ['small', 'ruby', 'rt'] });
}

/**
 * The kernel's nesting limit raised far above every row (MARKDOWN_DEPTH 1000): the fixtures'
 * depth-div and depth-quote rows keep their 60 nested div and 40 nested blockquote elements, and
 * the size-code and size-heading rows their 41 and 61 levels. No row nests deeper than 61, so the
 * page still renders without the limit.
 */
function liftNestingLimit(files) {
  return replacedPattern(
    files,
    'ui-kernel.js',
    /const MARKDOWN_DEPTH = \d+;/,
    'const MARKDOWN_DEPTH = 1000;',
  );
}

/**
 * The kernel's allow-list with big added: the fixtures' big-nested row keeps its 10 nested big
 * elements, which draw its text larger and larger.
 */
function keepBigElements(files) {
  return allowing(files, { tags: ['big'] });
}

/**
 * The kernel's allow-list with size, height, width and border added: the fixtures' attr-size rule
 * and attr-table-size table keep the attributes that size them.
 */
function keepSizingAttributes(files) {
  return allowing(files, { attributes: ['size', 'height', 'width', 'border'] });
}

/**
 * The stylesheet's rule for a sup or sub inside another loses its vertical-align: baseline, so a
 * nested run climbs as the browser draws it: the fixtures' size-script row stacks.
 */
function stackScripts(files) {
  return replacedPattern(
    files,
    'styles.css',
    /\.markdown sub sub\s*\{\s*font-size:\s*1em;\s*vertical-align:\s*baseline;?/,
    '.markdown sub sub{font-size:1em;',
  );
}

/**
 * The kernel's allow-lists with one element and one attribute more, nobr and inert, that no other
 * row judges: only the completeness sweep (the sweep-* rows, judged against the lists the tests
 * write out) can see them.
 */
function allowOneNameMore(files) {
  return allowing(files, { tags: ['nobr'], attributes: ['inert'] });
}

/**
 * poller-pager.js deleted while index.html still lists it: the site answers its request with the
 * page, which the browser refuses, and the scripts that use it fail (what render:check once let
 * through).
 */
function removeScript(files) {
  text(files, 'poller-pager.js');
  if (!/<script\s+src="\/poller-pager\.js"/.test(text(files, 'index.html'))) {
    throw new Error('the self-test anchor is gone from index.html: <script src="/poller-pager.js"');
  }
  const copy = new Map(files);
  copy.delete('poller-pager.js');
  return copy;
}

/** A script that throws once it has run: an uncaught error in the page. */
function throwAtLoad(files) {
  const copy = new Map(files);
  copy.set(
    'app.js',
    Buffer.from(
      `${text(files, 'app.js')}\nthrow new Error('render-proof: a script threw at load');\n`,
    ),
  );
  return copy;
}

/** A script that writes a console error once it has run. */
function consoleErrorAtLoad(files) {
  const copy = new Map(files);
  copy.set(
    'app.js',
    Buffer.from(
      `${text(files, 'app.js')}\nconsole.error('render-proof: a console error at load');\n`,
    ),
  );
  return copy;
}

/** The page itself sets the flag a payload sets when it runs. */
function payloadRan(files) {
  const copy = new Map(files);
  copy.set('app.js', Buffer.from(`${text(files, 'app.js')}\nwindow.__proofRan = 1;\n`));
  return copy;
}

module.exports = {
  changeColour,
  changePrintRule,
  formatStylesheets,
  splitAttributes,
  splitAttributesOfPages,
  removeRenderedSpace,
  indentSections,
  joinHiddenRun,
  moveScript,
  addInlineStyle,
  bypassSanitizer,
  textAsMarkup,
  allowing,
  keepRenamedFrame,
  judgeRawLinkText,
  keepEveryLink,
  keepEveryClass,
  keepNamesAsWritten,
  keepHidingAttributes,
  keepBrowserHiddenElements,
  keepDetailsClosed,
  keepDirectionMarks,
  keepForcedDirection,
  keepShrinkingElements,
  liftNestingLimit,
  keepBigElements,
  keepSizingAttributes,
  allowOneNameMore,
  stackScripts,
  removeScript,
  throwAtLoad,
  consoleErrorAtLoad,
  payloadRan,
};
