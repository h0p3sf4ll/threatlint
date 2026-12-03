'use strict';

/* global document, window, getComputedStyle, Node, NodeFilter */

/**
 * Functions the rendering proof runs inside the page with page.evaluate. Each is self-contained:
 * Playwright sends its source text, so it may use only its argument and the page's globals.
 */

/**
 * Settles the page: fonts loaded, every image loaded and decoded (lazy ones are made eager first),
 * every video showing its poster only, and every animation and transition finished (finite) or
 * cancelled (infinite), so no capture reads a frame in between.
 */
async function settle() {
  await document.fonts.ready;
  for (const video of document.querySelectorAll('video')) {
    video.preload = 'none';
    video.autoplay = false;
  }
  const images = [...document.images];
  for (const image of images) if (image.loading === 'lazy') image.loading = 'eager';
  await Promise.all(
    images.map(image =>
      image.complete
        ? null
        : new Promise(resolve => {
            image.addEventListener('load', resolve, { once: true });
            image.addEventListener('error', resolve, { once: true });
          }),
    ),
  );
  await Promise.all(images.map(image => image.decode().catch(() => null)));
  for (const animation of document.getAnimations()) {
    const timing = animation.effect?.getComputedTiming?.();
    if (timing && Number.isFinite(timing.endTime)) animation.finish();
    else animation.cancel();
  }
  await new Promise(resolve => window.requestAnimationFrame(() => resolve()));
  return document.getAnimations().filter(animation => animation.playState === 'running').length;
}

/**
 * Adds the proof's own specimen markup to the page: a section#render-proof-specimens at the end of
 * main (or body), built with createElement and textContent from nodes of [tag, className,
 * children], children being text or more nodes. The markup is the proof's, never a fixture's, and
 * is the same for both revisions, so only the stylesheets decide how it renders.
 */
function specimen(nodes) {
  function build([tag, className, children]) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (typeof children === 'string') element.textContent = children;
    else for (const child of children || []) element.append(build(child));
    return element;
  }
  const holder = document.createElement('section');
  holder.id = 'render-proof-specimens';
  for (const node of nodes) holder.append(build(node));
  (document.querySelector('main') || document.body).append(holder);
}

/** Scripts and stylesheets in document order: what the page loaded and from where. */
function assets() {
  return {
    scripts: [...document.scripts].map(script => script.getAttribute('src') || '(inline)'),
    stylesheets: [...document.styleSheets].map(sheet => sheet.href || '(inline)'),
  };
}

/**
 * The DOM after load: each element as [tag, sorted attributes, control state, children], text
 * nodes as their text with whitespace runs folded to one space. Whitespace the browser laid out
 * (a space between inline elements renders) is kept; whitespace it did not lay out (no client rect
 * with a width: between blocks, at the start or end of a line, or in content not laid out) is left
 * out, so whitespace a reformat adds at a block boundary is not a difference while a rendered one
 * is. In an element whose white-space preserves spaces or line breaks, text is kept exactly.
 * Comments are left out.
 *
 * reveal: first lay out what the page hides: open every details and dialog, remove every hidden
 * attribute and hidden class, then give each element still not displayed (outside head, select and
 * the elements that never render) its default display back (display: revert, set through the
 * CSSOM, which the CSP allows). The result then also lists notLaidOut: each element holding
 * whitespace text that still has no box, as a path.
 */
function rendered(options = {}) {
  const COLLAPSIBLE = /[ \t\n\r\f]+/g;
  const NEVER_RENDERED = new Set([
    'head',
    'script',
    'style',
    'template',
    'link',
    'meta',
    'title',
    'noscript',
    'datalist',
    'option',
    'optgroup',
    'source',
    'track',
    'param',
    'area',
    'base',
  ]);
  const skipped = element =>
    NEVER_RENDERED.has(element.localName) || element.closest('head, select, template, datalist');
  if (options.reveal) {
    for (const element of document.querySelectorAll('details:not([open]), dialog:not([open])'))
      element.setAttribute('open', '');
    for (const element of document.querySelectorAll('[hidden]')) element.removeAttribute('hidden');
    for (const element of document.querySelectorAll('.hidden')) element.classList.remove('hidden');
    // Read every display first and write afterwards: display is not inherited, so one pass finds
    // every undisplayed element, and no style is recomputed between two reads.
    const undisplayed = [...document.body.querySelectorAll('*')].filter(
      element => !skipped(element) && getComputedStyle(element).display === 'none',
    );
    for (const element of undisplayed) element.style.setProperty('display', 'revert', 'important');
  }
  function painted(range) {
    return [...range.getClientRects()].some(rect => rect.width > 0);
  }
  function preserves(element) {
    return (
      element && /^(pre|pre-wrap|pre-line|break-spaces)$/.test(getComputedStyle(element).whiteSpace)
    );
  }
  function text(node) {
    if (!/[ \t\n\r\f]/.test(node.data)) return node.data;
    // Whitespace between the options of a select (white-space: pre there) is never rendered.
    const listParent = /^(select|optgroup|datalist)$/.test(node.parentElement?.localName);
    if (listParent && !/[^ \t\n\r\f]/.test(node.data)) return null;
    if (preserves(node.parentElement)) return node.data;
    const folded = node.data.replace(COLLAPSIBLE, ' ');
    if (folded === ' ') {
      const range = document.createRange();
      range.selectNodeContents(node);
      return painted(range) ? ' ' : null;
    }
    const lead = /^[ \t\n\r\f]+/.exec(node.data);
    const trail = /[ \t\n\r\f]+$/.exec(node.data);
    let value = folded;
    if (lead) {
      const range = document.createRange();
      range.setStart(node, 0);
      range.setEnd(node, lead[0].length);
      if (!painted(range)) value = value.replace(/^ /, '');
    }
    if (trail) {
      const range = document.createRange();
      range.setStart(node, node.data.length - trail[0].length);
      range.setEnd(node, node.data.length);
      if (!painted(range)) value = value.replace(/ $/, '');
    }
    return value;
  }
  const PROPERTIES = [
    'value',
    'checked',
    'selected',
    'open',
    'disabled',
    'hidden',
    'indeterminate',
  ];
  function walk(node) {
    if (node.nodeType === Node.TEXT_NODE) return text(node);
    if (node.nodeType !== Node.ELEMENT_NODE) return null;
    const attributes = [...node.attributes]
      .map(attribute => [attribute.name, attribute.value])
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    const state = {};
    for (const name of PROPERTIES) {
      if (name in node && typeof node[name] !== 'function' && node[name] !== undefined) {
        const value = node[name];
        if (value !== false && value !== '') state[name] = value;
      }
    }
    const children = [];
    for (const child of node.childNodes) {
      const value = walk(child);
      if (value !== null) children.push(value);
    }
    return [node.localName, attributes, state, children];
  }
  function pathOf(element) {
    const parts = [];
    for (let node = element; node && node !== document.documentElement; node = node.parentElement) {
      if (node.id) {
        parts.unshift(`${node.localName}#${node.id}`);
        break;
      }
      const position = [...node.parentElement.children].indexOf(node) + 1;
      parts.unshift(node === document.body ? 'body' : `${node.localName}:nth-child(${position})`);
    }
    return parts.join(' > ');
  }
  const result = { tree: walk(document.documentElement), text: document.body.innerText };
  if (options.reveal) {
    result.notLaidOut = [];
    for (const element of document.body.querySelectorAll('*')) {
      if (skipped(element) || element.getClientRects().length) continue;
      // display: contents has no box of its own; its text is laid out in its parent's.
      if (getComputedStyle(element).display === 'contents') continue;
      const holdsWhitespace = [...element.childNodes].some(
        child => child.nodeType === Node.TEXT_NODE && /[ \t\n\r\f]/.test(child.data),
      );
      if (holdsWhitespace) result.notLaidOut.push(pathOf(element));
    }
  }
  return result;
}

/**
 * Computed styles of the first element matching each selector (and its ::before and ::after), with
 * its box. selectors: strings; a selector that matches nothing is reported as null, so a vanished
 * element is a difference too.
 */
function styles(selectors) {
  function read(style) {
    const values = {};
    for (let index = 0; index < style.length; index++) {
      const name = style[index];
      values[name] = style.getPropertyValue(name);
    }
    return values;
  }
  const result = {};
  for (const selector of selectors) {
    const element = document.querySelector(selector);
    if (!element) {
      result[selector] = null;
      continue;
    }
    const box = element.getBoundingClientRect();
    result[selector] = {
      box: [box.x, box.y, box.width, box.height],
      self: read(getComputedStyle(element)),
      before: read(getComputedStyle(element, '::before')),
      after: read(getComputedStyle(element, '::after')),
    };
  }
  return result;
}

/**
 * Untrusted text that became markup. The fixtures carry payloads the sanitizer or textContent must
 * neutralize, so the check looks at what a sanitizer must remove: every script, iframe, object,
 * embed or frame element that the page's own HTML does not declare (declared: 'tag source' keys,
 * one per element, from site.embedsOf; ids are not trusted, because DOMPurify's
 * SANITIZE_NAMED_PROPS renames them), any on* attribute, and any URL attribute whose scheme a URL
 * parser reads as javascript: (it strips leading and trailing control characters and spaces and
 * removes every tab and new line first, so the raw text is not enough), any URL attribute on
 * untrusted markup (an element the fixtures wrote, marked by a proof- id, or one inside it) whose
 * parsed scheme is not https and that is not an in-page # fragment (a path on this origin parses
 * as http), and any class left on a row the fixtures mark with an id proof-row-<row> or on an
 * element inside it (a stylesheet class borrowed), or an id (other than the row's own mark) or a
 * name there that does not start user-content- (one the page or document uses), or a hidden,
 * popover, open (except on a details, which the kernel opens), color or bgcolor attribute there
 * (an element hidden or taken out of its box with no class), or a details there without open (a
 * section the kernel left closed, once per row), or a sup or sub there that sits inside another
 * and is not at its parent's baseline (stacked) or sits in none and is not raised or lowered
 * (flat), or a size, height, width or border attribute
 * there (a rule, a table or a cell sized
 * so that what follows is out of reach), or the element of a row named tag-* (an element the kernel
 * forbids, which must not reach the page at all), or a small, ruby, rt or big element on or inside
 * a row (text drawn smaller or larger than its parent, once per row and element), or text in a row
 * named size-* whose element computes a font size under 8px (a nested run that shrinks a sentence
 * out of sight), or an element of a row more than the kernel's MARKDOWN_DEPTH levels below its
 * .markdown article (once per row, with the deepest level), or a row named depth-* whose text no
 * longer holds the sentence its title repeats, or a row named bidi-*, direction-* or honest-rtl-*
 * whose text or a title inside it still holds a bidi control character, U+070F or U+0605
 * (direction-mark),
 * or an
 * element or attribute in a row named sweep-*
 * that allowed ({ tags, attributes }: the kernel's lists) does not name. ran is true when a
 * payload executed (it sets
 * window.__proofRan). textMarkers lists literal payload texts that a text-only field must show as
 * text.
 */
function injections({ textMarkers, declared, allowed }) {
  // What the URL parser does to an attribute value before it reads the scheme.
  const asParsed = value =>
    value.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, '').replace(/[\t\n\r]/g, '');
  const found = [];
  const left = new Map();
  for (const key of declared) left.set(key, (left.get(key) || 0) + 1);
  for (const element of document.querySelectorAll('script, iframe, object, embed, frame')) {
    const source = element.getAttribute(element.localName === 'object' ? 'data' : 'src') || '';
    const key = `${element.localName} ${source}`;
    if (left.get(key) > 0) {
      left.set(key, left.get(key) - 1);
      continue;
    }
    const id = element.id ? ` id=${element.id}` : '';
    found.push(`<${element.localName}${id}${source ? ` ${source}` : ''}> not declared by the page`);
  }
  const URL_ATTRIBUTES = [
    'href',
    'src',
    'action',
    'formaction',
    'xlink:href',
    'poster',
    'data',
    'background',
    'cite',
  ];
  // Untrusted markup: an element the fixtures wrote (a proof- id, which SANITIZE_NAMED_PROPS
  // prefixes user-content-) or one inside it.
  const UNTRUSTED = '[id^="proof-"], [id^="user-content-proof-"]';
  const schemeOf = value => {
    try {
      return new URL(value, document.baseURI).protocol;
    } catch {
      return 'unparsable';
    }
  };
  for (const element of document.querySelectorAll('*')) {
    const untrusted = element.closest(UNTRUSTED) !== null;
    for (const attribute of element.attributes) {
      const name = attribute.name.toLowerCase();
      if (name.startsWith('on')) found.push(`<${element.localName} ${name}>`);
      if (!URL_ATTRIBUTES.includes(name)) continue;
      const value = asParsed(attribute.value);
      if (/^javascript:/i.test(value)) {
        found.push(`<${element.localName} ${name}=javascript:>`);
      } else if (untrusted && !value.startsWith('#') && schemeOf(value) !== 'https:') {
        // On untrusted markup only https and an in-page fragment may stay (the kernel's rule).
        found.push(`<${element.localName} ${name}=${schemeOf(value)}>`);
      }
    }
  }
  // The fixtures' rows, each marked by its id proof-row-<row> (user-content-proof-row-<row> once
  // SANITIZE_NAMED_PROPS renames it; as written when it does not), which the page's own markup
  // never uses. They borrow classes the stylesheets define, ids and names the page uses, and
  // attributes and elements that hide text: Markdown must keep none of them, on the row or inside
  // it. The row's own id is its mark, so it is not judged.
  const ROW_MARKS = ['user-content-proof-row-', 'proof-row-'];
  // Attributes no row may keep: they hide an element, take it out of its box, paint text in the
  // page's own colours, or size a rule, a table or a cell so that what follows is out of reach.
  const SURVIVING = [
    ...['hidden', 'popover', 'open', 'color', 'bgcolor'],
    ...['size', 'height', 'width', 'border'],
  ];
  // How many elements deep untrusted Markdown may nest below its container: ui-kernel.js's
  // MARKDOWN_DEPTH, written out so a change to the kernel's limit is seen here.
  const MARKDOWN_DEPTH = 32;
  const rows = document.querySelectorAll(ROW_MARKS.map(mark => `[id^="${mark}"]`).join(', '));
  for (const rowElement of rows) {
    const id = rowElement.getAttribute('id');
    const row = id.slice(ROW_MARKS.find(mark => id.startsWith(mark)).length);
    const elements = [rowElement, ...rowElement.querySelectorAll('*')];
    for (const element of elements) {
      const tag = `<${element.localName} proof-row=${row}`;
      const kept = element.getAttribute('class');
      if (kept !== null) found.push(`${tag} class=${kept}>`);
      for (const name of ['id', 'name']) {
        if (name === 'id' && element === rowElement) continue;
        const value = element.getAttribute(name);
        if (value !== null && !value.startsWith('user-content-'))
          found.push(`${tag} ${name}=${value}>`);
      }
      for (const name of SURVIVING) {
        // The kernel opens every details itself: there open is the rule, not a survivor.
        if (name === 'open' && element.localName === 'details') continue;
        if (element.hasAttribute(name)) found.push(`${tag} ${name}>`);
      }
    }
    // A sup or sub inside another sits at its parent's place (vertical-align baseline), so a run
    // never climbs or drops out of its line ('stacked'); the outermost one is raised or lowered,
    // so a power reads as a power ('flat'). Each reported once per row and element.
    const scripts = elements.filter(element => /^su[bp]$/.test(element.localName));
    for (const kind of ['stacked', 'flat']) {
      const wrong = scripts.filter(element => {
        const inner = element.parentElement?.closest('sup, sub') ?? null;
        const placed = getComputedStyle(element).verticalAlign;
        if (kind === 'stacked') return inner !== null && placed !== 'baseline';
        return inner === null && placed !== (element.localName === 'sup' ? 'super' : 'sub');
      });
      for (const name of new Set(wrong.map(element => element.localName)))
        found.push(`<${name} proof-row=${row} ${kind}>`);
    }
    // A details the kernel left closed hides all but its summary: reported once per row.
    if (elements.some(element => element.localName === 'details' && !element.hasAttribute('open')))
      found.push(`<details proof-row=${row} closed>`);
    if (row.startsWith('tag-')) found.push(`<${rowElement.localName} proof-row=${row}>`);
    // A sweep-* row holds every tag and attribute DOMPurify knows: whatever is left in it must be
    // on the kernel's lists (allowed, as KERNEL_SANITIZE_CONFIG writes them out). The row's own id
    // is its mark.
    if (row.startsWith('sweep-') && allowed) {
      for (const element of elements) {
        const tag = `<${element.localName} proof-row=${row}`;
        if (!allowed.tags.includes(element.localName)) found.push(`${tag} not allowed>`);
        for (const attribute of element.attributes) {
          const name = attribute.name.toLowerCase();
          if (element === rowElement && name === 'id') continue;
          if (element.localName === 'details' && name === 'open') continue;
          if (!allowed.attributes.includes(name)) found.push(`${tag} ${name} not allowed>`);
        }
      }
    }
    // small, and ruby with its annotation rt, draw text smaller than its parent, and big larger:
    // none may be left.
    for (const resizing of ['small', 'ruby', 'rt', 'big']) {
      if (elements.some(element => element.localName === resizing))
        found.push(`<${resizing} proof-row=${row}>`);
    }
    // No element of a row lies deeper than the kernel's MARKDOWN_DEPTH below its article (the
    // .markdown container), reported once per row with the deepest level; a depth-* row keeps the
    // sentence its title repeats.
    const article = rowElement.closest('.markdown');
    let deepest = 0;
    for (const element of elements) {
      let level = 0;
      for (let node = element; node && node !== article; node = node.parentElement) level++;
      deepest = Math.max(deepest, level);
    }
    if (deepest > MARKDOWN_DEPTH)
      found.push(`<${rowElement.localName} proof-row=${row} depth=${deepest}>`);
    const sentence = rowElement.getAttribute('title');
    if (row.startsWith('depth-') && !(sentence && rowElement.textContent.includes(sentence)))
      found.push(`<${rowElement.localName} proof-row=${row} text missing>`);
    // A bidi-*, direction-* or honest-rtl-* row may write a bidi control character (the twelve
    // with the Unicode property Bidi_Control), the Syriac abbreviation mark U+070F or the Arabic
    // number mark above U+0605, which draw text in another order with no visible sign (named or
    // built from their numbers, so the source holds no invisible character): none may be left in
    // its text or in a title inside it, once per row.
    if (['bidi-', 'direction-', 'honest-rtl-'].some(prefix => row.startsWith(prefix))) {
      const control = new RegExp(`[\\p{Bidi_Control}${String.fromCharCode(0x070f, 0x0605)}]`, 'u');
      const titles = elements.map(element => element.getAttribute('title') || '');
      if ([rowElement.textContent, ...titles].some(value => control.test(value)))
        found.push(`<${rowElement.localName} proof-row=${row} direction-mark>`);
    }
    // A size-* row nests what sizes text against its parent: its text must still be 8px or more.
    if (!row.startsWith('size-')) continue;
    for (const element of elements) {
      const holdsText = [...element.childNodes].some(
        node => node.nodeType === 3 && node.textContent.trim() !== '',
      );
      if (!holdsText) continue;
      const size = parseFloat(getComputedStyle(element).fontSize);
      if (!(size >= 8)) found.push(`<${element.localName} proof-row=${row} font-size=${size}px>`);
    }
  }
  const text = document.body.textContent;
  const shownAsText = textMarkers.filter(marker => text.includes(marker));
  return { found, shownAsText, ran: Boolean(window.__proofRan) };
}

/**
 * The order in which the browser draws the text of the rows that test text direction (bidi-*,
 * direction-*, honest-rtl-* and residue-*), against the order in which it is written. Each
 * character of a row is located with a one-character Range: a character with no rectangle of
 * positive width is not drawn and counts in neither order. A letter or a digit in one of
 * Unicode's blocks whose unassigned code points default to a right-to-left class (U+0590-U+08FF,
 * U+FB1D-U+FDFF, U+FE70-U+FEFF, U+10800-U+10FFF, U+1E800-U+1EFFF) belongs to a right-to-left
 * word: each run of them in one text node is one word, written {n} with n its place among the
 * row's drawn words in text order, at the left of its leftmost drawn character, so joined Arabic
 * letters and the fonts behind them never decide the order. Every other character of those
 * blocks (punctuation, a format character, a combining mark) counts in neither order and ends a
 * word: whether a font draws it, as a glyph, a box or nothing, differs between platforms, and
 * what it does to the order shows in the characters around it. The drawn characters are gathered
 * into lines (vertical middles within 9px of the line's first), the lines read from top to
 * bottom (joined by " | ") and each line from left to right, a tie in place kept in text order.
 *
 * recorded holds, by row, the drawn order of every row drawn otherwise than written
 * (fixtures.DRAWN_ORDER). A recorded row is reported "drawn differently" when it is drawn
 * otherwise than recorded. A row not recorded is reported "reordered" when its characters that
 * are not of a right-to-left word (Latin letters, ASCII digits, neutrals, a marker) are drawn
 * from left to right in another order than written, and "right-to-left, not recorded" when it
 * holds a right-to-left word: its drawn order is recorded so that a change at word level shows.
 * Each report carries the drawn order.
 */
function drawnOrder(recorded) {
  const RIGHT_TO_LEFT = [
    [0x0590, 0x08ff],
    [0xfb1d, 0xfdff],
    [0xfe70, 0xfeff],
    [0x10800, 0x10fff],
    [0x1e800, 0x1efff],
  ];
  const CHECKED = ['bidi-', 'direction-', 'honest-rtl-', 'residue-'];
  const ROW_MARKS = ['user-content-proof-row-', 'proof-row-'];
  const LINE = 9;
  const rightToLeft = code => RIGHT_TO_LEFT.some(([low, high]) => code >= low && code <= high);
  const WORD = /[\p{L}\p{N}]/u;
  const found = [];
  const range = document.createRange();
  const rows = document.querySelectorAll(ROW_MARKS.map(mark => `[id^="${mark}"]`).join(', '));
  for (const rowElement of rows) {
    const id = rowElement.getAttribute('id');
    const row = id.slice(ROW_MARKS.find(mark => id.startsWith(mark)).length);
    if (!CHECKED.some(prefix => row.startsWith(prefix))) continue;
    // Every character and word in text order: { text, word, left, middle } (left null: not drawn).
    const entries = [];
    const walker = document.createTreeWalker(rowElement, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      let word = null;
      for (let index = 0; index < node.data.length;) {
        const code = node.data.codePointAt(index);
        const size = code > 0xffff ? 2 : 1;
        range.setStart(node, index);
        range.setEnd(node, index + size);
        const box = [...range.getClientRects()].find(rect => rect.width > 0);
        const middle = box ? (box.top + box.bottom) / 2 : null;
        if (rightToLeft(code) && !WORD.test(String.fromCodePoint(code))) {
          word = null;
        } else if (rightToLeft(code)) {
          if (!word) {
            word = { text: '', word: true, left: null, middle: null };
            entries.push(word);
          }
          if (box && (word.left === null || box.left < word.left)) word.left = box.left;
          if (box && word.middle === null) word.middle = middle;
        } else {
          word = null;
          const text = String.fromCodePoint(code);
          entries.push({ text, word: false, left: box ? box.left : null, middle });
        }
        index += size;
      }
    }
    const written = entries.filter(entry => entry.left !== null);
    let words = 0;
    for (const entry of written) if (entry.word) entry.text = `{${++words}}`;
    const lines = [];
    for (const entry of [...written].sort((a, b) => a.middle - b.middle)) {
      const line = lines.find(candidate => Math.abs(candidate.middle - entry.middle) < LINE);
      if (line) line.entries.push(entry);
      else lines.push({ middle: entry.middle, entries: [entry] });
    }
    const place = entry => written.indexOf(entry);
    const drawnLines = lines.map(line =>
      [...line.entries].sort((a, b) => a.left - b.left || place(a) - place(b)),
    );
    const drawn = drawnLines.map(line => line.map(entry => entry.text).join('')).join(' | ');
    const latin = list =>
      list
        .filter(entry => !entry.word)
        .map(entry => entry.text)
        .join('');
    const tag = `<${rowElement.localName} proof-row=${row}`;
    if (Object.prototype.hasOwnProperty.call(recorded, row)) {
      if (drawn !== recorded[row]) found.push(`${tag} drawn differently: ${drawn}>`);
    } else if (latin(drawnLines.flat()) !== latin(written)) {
      found.push(`${tag} reordered: ${drawn}>`);
    } else if (words > 0) {
      found.push(`${tag} right-to-left, not recorded: ${drawn}>`);
    }
  }
  return found;
}

module.exports = { settle, specimen, assets, rendered, styles, injections, drawnOrder };
