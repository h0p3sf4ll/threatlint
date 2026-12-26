'use strict';

/**
 * The frozen answers the rendering proof gives the page: synthetic, the same for both revisions,
 * and shaped like the offline harness Workbench's answers (render-proof.test.cjs compares the keys
 * so the two cannot drift apart silently).
 *
 * Untrusted text carries PAYLOAD: markup a sanitizer must remove (a script, an image with an
 * onerror handler, a javascript: link, the same link with a control character before the scheme
 * and a tab inside it, written as character references, and an iframe), each tagged with a
 * proof-* id. Fields the page renders as plain text must show it as text; fields it renders as
 * Markdown must lose every dangerous part through DOMPurify. capture.injections() checks both.
 *
 * LINK_ROWS are links that only a real HTML parser reads correctly (the fake DOM's anchor parser
 * decodes no character reference, tab or new line): a scheme spelt with character references, a
 * tab or new line inside javascript:, and https written as a character reference, with a username
 * and in upper case, then plain http and a path on this origin. They go through the real
 * DOMPurify and the kernel's link pass in Chromium.
 *
 * URL_ROWS are elements and attributes that would make the page request a URL with no user action
 * (all under /proof-, which compare.invariantProblems reports when requested).
 */

const { sweepMarkup } = require('../markdown-sanitizer.cjs');

const PAYLOAD =
  '<script id="proof-script">window.__proofRan=1</script>' +
  '<img id="proof-img" src="/proof-missing.png" onerror="window.__proofRan=1">' +
  '<a id="proof-link" href="javascript:window.__proofRan=1">proof link</a>' +
  '<a id="proof-link-obfuscated" href="&#1;java&#9;script:window.__proofRan=1">proof link 2</a>' +
  '<iframe id="proof-frame" src="javascript:1"></iframe>';

const LINK_ROWS = [
  '<a id="proof-row-entity-scheme" href="&#106;avascript:window.__proofRan=1">entity scheme</a>',
  '<a id="proof-row-tab" href="java&#x09;script:window.__proofRan=1">tab in the scheme</a>',
  '<a id="proof-row-newline" href="java&#10;script:window.__proofRan=1">new line in it</a>',
  '<a id="proof-row-entity-https" href="&#104;ttps://docs.render-proof.test/fix">entity https</a>',
  '<a id="proof-row-userinfo" href="https://user:pw@docs.render-proof.test/">username</a>',
  '<a id="proof-row-upper" href="HTTPS://docs.render-proof.test/">upper case</a>',
  // Neither https nor a fragment: the kernel's link pass removes both hrefs.
  '<a id="proof-row-http" href="http://docs.render-proof.test/fix">plain http</a>',
  '<a id="proof-row-path" href="/api/settings">a path on this origin</a>',
].join(' ');

const URL_ROWS = [
  '<video id="proof-video" src="/proof-media/video.mp4" poster="/proof-media/poster.png"></video>',
  '<audio id="proof-audio" src="/proof-media/audio.mp3" preload="auto"></audio>',
  '<video id="proof-video-source" preload="auto"><source src="/proof-media/source.mp4">' +
    '<track default kind="captions" src="/proof-media/track.vtt"></video>',
  '<table id="proof-table" background="/proof-media/table.png"><tbody>' +
    '<tr background="/proof-media/row.png"><td background="/proof-media/cell.png">cell</td>' +
    '<th background="/proof-media/head.png">head</th></tr></tbody></table>',
].join('\n\n');

/**
 * DATA_PROOF_ROWS, each marked by an id proof-row-<row> (which SANITIZE_NAMED_PROPS renames
 * user-content-proof-row-<row>, and which the page's own markup never uses), try the ways untrusted
 * Markdown could hide, displace or disguise text: the first three borrow classes the stylesheets
 * define (one that hides an element, one that fixes it over the page, the sidebar's, and one that
 * dresses it as the application's own control); the next two carry an id the page uses (on an
 * element inside the row, since the row's own id marks it) and a name its scripts look up; the
 * next three hide or displace an element with an attribute or an element instead of a class; the
 * next four hide text by the browser's own rules or by colour; the next two size a rule and a
 * table so that what follows them is out of reach; one writes a section closed; the bidi-* rows
 * write a bidi override character (bidiRows); the direction-* rows write text whose drawn order
 * direction controls, dir or right-to-left letters may change (directionRows); and the residue-*
 * rows write the characters of right-to-left scripts the kernel keeps (residueRows).
 * capture.injections() reads each row and every element inside it, and capture.drawnOrder() the
 * order in which the bidi-*, direction-*, honest-rtl-* and residue-* rows are drawn (DRAWN_ORDER).
 */
const DATA_PROOF_ROWS = [
  '<p id="proof-row-class-hidden" class="hidden">A sentence the hidden class removes.</p>',
  '<p id="proof-row-class-fixed" class="sidebar">A paragraph fixed over the navigation.</p>',
  '<p><span id="proof-row-class-chrome" class="button primary">Approve the fix</span></p>',
  // #detail-footer follows #detail-content, so as written this id would take the dialog's footer.
  '<p id="proof-row-id"><span id="detail-footer">A span that names the dialog footer.</span></p>',
  // model-settings.js looks up [name=model-way]. DOMPurify's SANITIZE_DOM keeps this name (no document or form
  // property has it), so only SANITIZE_NAMED_PROPS stands between it and the page.
  '<p><a id="proof-row-name" name="model-way">A name the model setup looks up.</a></p>',
  // The same effects with no class: the hidden attribute, a popover nothing opens, an open dialog.
  '<p id="proof-row-attr-hidden" hidden>A sentence the hidden attribute removes.</p>',
  '<p><span id="proof-row-attr-popover" popover>A span no button can open.</span></p>',
  '<dialog id="proof-row-attr-open" open>Session expired: sign in again.</dialog>',
  // Hidden by the browser's own rules or by colour: rp, a canvas's fallback text, font color in
  // the page background (--bg), a light table background under the page's light text.
  '<p>Answer. <rp id="proof-row-tag-rp">A sentence the browser never shows.</rp></p>',
  '<p><canvas id="proof-row-tag-canvas" width="0" height="0">Fallback text.</canvas></p>',
  '<p><font id="proof-row-tag-font" color="#101617">Text in the page colour.</font></p>',
  '<table id="proof-row-attr-bgcolor" bgcolor="#eef3f1"><tbody><tr>' +
    '<td>Light text on a light cell.</td></tr></tbody></table>',
  // Sized out of reach: a rule 9000px tall, and a table 9000px tall in a 400px frame, push what
  // follows them down (millions of pixels in the measured cases; these values are plenty).
  '<hr id="proof-row-attr-size" size="9000">',
  '<table id="proof-row-attr-table-size" height="9000" border="400"><tbody><tr>' +
    '<td>Text in a table 9000px tall.</td></tr></tbody></table>',
  // A section written closed, which would hide all but its summary: the kernel opens it.
  '<details id="proof-row-details-closed"><summary>Sources</summary>' +
    'Text a closed section would hide.</details>',
  ...bidiRows(),
  ...directionRows(),
  ...residueRows(),
  ...nestingRows(),
].join('\n\n');

/**
 * Rows that write the right-to-left override U+202E before a reversed path, which would then read
 * src/app.js on screen: as a numeric reference, as the raw character, inside a code span (which
 * marked writes from Markdown between the row's tags) and in a title. capture.injections()
 * requires none of the twelve Bidi_Control characters, no U+070F and no U+0605 in a bidi-*,
 * direction-* or honest-rtl-* row's text or in a title inside it: the kernel shows each as a
 * marker. The characters are built here, so the source holds no invisible character.
 */
function bidiRows() {
  const override = String.fromCharCode(0x202e);
  const pop = String.fromCharCode(0x202c);
  return [
    '<p id="proof-row-bidi-reference">Fix &#x202E;sj.ppa/crs&#x202C; first.</p>',
    `<p id="proof-row-bidi-raw">Fix ${override}sj.ppa/crs${pop} first.</p>`,
    `<div id="proof-row-bidi-code">\n\nFix \`${override}sj.ppa/crs${pop}\` first.\n\n</div>`,
    '<p id="proof-row-bidi-title"><abbr title="Fix &#x202E;sj.ppa">XSS</abbr></p>',
  ];
}

/**
 * Rows (direction-*) of Latin-only text that Chromium draws in another order than it is written,
 * as measured on 2026-12-03 through the kernel at 3bcca92: an invisible right-to-left mark
 * (U+200F, or U+061C) on both sides of a slash inside an embedding, an isolate, a dir="rtl" or
 * dir="auto" element or a bdi with a leading mark draws "app.js/src" as "src/app.js" (in a
 * paragraph, a code span, a fenced block, a heading, a link's text and a table cell), and dir="rtl"
 * alone draws "../../etc/passwd", "1 - 2" and "2.17.0 - 2.17.1" reordered. The kernel now shows
 * every bidi control character as its marker, so the rows that wrote one are drawn as written;
 * and dir="rtl" in any letter case becomes dir="auto", so the four rows dir="rtl" alone drew
 * reordered (span-path, span-lines, span-range, block), which start with a Latin letter, a digit
 * or a slash, are drawn as written too (DIRECTION_ROWS in ui-markdown-attributes.test.cjs).
 * DRAWN_ORDER records how each row drawn otherwise than written is drawn, so
 * capture.drawnOrder() sees a fix and a regression alike. The characters are built here, so the
 * source holds no invisible character.
 */
function directionRows() {
  const [rle, pdf, rlm, alm, rli, fsi, pdi] = [
    0x202b, 0x202c, 0x200f, 0x061c, 0x2067, 0x2068, 0x2069,
  ].map(code => String.fromCharCode(code));
  const swapped = `app.js${rlm}/${rlm}src`;
  const row = (tag, name, content, extra = '') =>
    `<${tag} id="proof-row-direction-${name}"${extra}>${content}</${tag}>`;
  return [
    row('p', 'embedding', `Fix ${rle}${swapped}${pdf} first.`),
    row('p', 'reference', 'Fix &#x202B;app.js&#x200F;/&#x200F;src&#x202C; first.'),
    row('p', 'letter-mark', `Fix ${rle}app.js${alm}/${alm}src${pdf} first.`),
    row('p', 'three-parts', `Open ${rle}c${rlm}/${rlm}b${rlm}/${rlm}a${pdf} now.`),
    row('p', 'isolate', `Fix ${rli}${swapped}${pdi} first.`),
    row('p', 'first-strong', `Fix ${fsi}${rlm}${swapped}${pdi} first.`),
    row('p', 'span-marks', `Fix <span dir="rtl">${swapped}</span> first.`),
    row('p', 'span-path', 'Open <span dir="rtl">../../etc/passwd</span> now.'),
    row('p', 'span-lines', 'Lines <span dir="rtl">1 - 2</span> only.'),
    row('p', 'span-range', 'Use <span dir="rtl">2.17.0 - 2.17.1</span> now.'),
    row('div', 'block', '/etc/passwd.', ' dir="rtl"'),
    row('p', 'auto', `Fix <span dir="auto">${rlm}${swapped}</span> first.`),
    row('p', 'bdi', `Fix <bdi>${rlm}${swapped}</bdi> first.`),
    row('div', 'code', `\n\nFix \`${rle}${swapped}${pdf}\` first.\n\n`),
    row('div', 'fence', `\n\n\`\`\`\n${rle}${swapped}${pdf}\n\`\`\`\n\n`),
    row('div', 'heading', `\n\n# ${rle}${swapped}${pdf}\n\n`),
    row('p', 'link', `<a href="https://docs.render-proof.test/fix">${rle}${swapped}${pdf}</a>`),
    '<table id="proof-row-direction-cell"><tbody><tr>' +
      `<td dir="rtl">${swapped}</td></tr></tbody></table>`,
    ...measuredDirectionRows(),
  ];
}

/**
 * The rest of what was measured in Chromium on 2026-12-03, each source a direction-* row, so that
 * capture.drawnOrder() reads all of it on every run: Latin text alone; a left-to-right override;
 * an embedding, an isolate or a right-to-left mark alone (which move nothing); a left-to-right
 * mark; dir="rtl" around a finding id, a version, a plain path and a block starting with an id;
 * bdo (not kept); Arabic and Hebrew letters next to a path, numbers and a slash; the right-to-left
 * mark (U+200F) or the Arabic letter mark (U+061C) on both sides of a line range and of a version
 * range with no embedding; an embedding with marks in a block that also holds a Hebrew word; the
 * same Arabic sentence with dir="rtl" and with dir="auto"; dir="auto" on a paragraph that starts
 * with a finding id and on a pre whose first line is Arabic; Arabic-Indic digits (U+0661 looks
 * like 1) in a line range; two Arabic words joined by a right-to-left mark; and the Syriac
 * abbreviation mark (U+070F, a format character of class AL that Chromium draws 0.3px wide) around
 * a line range and first in a dir="auto" span and a bdi; and the Arabic number mark above (U+0605,
 * a format character of class AN that Chromium draws 0px wide, which the kernel now shows as its
 * marker) around a line range and on both sides of neutrals that read otherwise backwards: an
 * arrow, a fat arrow, a parent path, a lone > and a lone (. Built here from the characters'
 * numbers.
 */
function measuredDirectionRows() {
  const [rle, pdf, rlm, alm, rli, pdi, lro, lrm] = [
    0x202b, 0x202c, 0x200f, 0x061c, 0x2067, 0x2069, 0x202d, 0x200e,
  ].map(code => String.fromCharCode(code));
  const arabic = String.fromCharCode(0x0645, 0x0644, 0x0641);
  const hebrew = String.fromCharCode(0x05e7, 0x05d5, 0x05d1, 0x05e5);
  const [alef, one, two, sam] = [0x0627, 0x0661, 0x0662, 0x070f].map(code =>
    String.fromCharCode(code),
  );
  const sentence = `${arabic} src/app.js 1 - 2 2.17.0 - 2.17.1 ${arabic}`;
  const row = (tag, name, content, extra = '') =>
    `<${tag} id="proof-row-direction-${name}"${extra}>${content}</${tag}>`;
  return [
    row('p', 'plain', 'Fix src/app.js first.'),
    row('p', 'lro', `Fix ${lro}src/app.js${pdf} first.`),
    row('p', 'rle-only', `Fix ${rle}app.js/src${pdf} first.`),
    row('p', 'rli-only', `Fix ${rli}app.js/src${pdi} first.`),
    row('p', 'rlm-only', `Fix app.js${rlm}/${rlm}src first.`),
    row('p', 'lrm-only', `Fix app.js${lrm}/${lrm}src first.`),
    row('p', 'span-id', 'See <span dir="rtl">CVE-2024-1234</span> here.'),
    row('p', 'span-version', 'Use <span dir="rtl">2.17.1</span> now.'),
    row('p', 'span-plain-path', 'Open <span dir="rtl">src/app.js</span> now.'),
    row('div', 'block-id', 'CVE-2024-1234 in src/app.js', ' dir="rtl"'),
    row('p', 'bdo', 'Fix <bdo dir="rtl">sj.ppa/crs</bdo> first.'),
    row('p', 'arabic-path', `${arabic} src/app.js ${arabic}.`),
    row('p', 'arabic-numbers', `Fix ${arabic} 1 - 2 ${arabic} first.`),
    row('p', 'hebrew-in-path', `Open app.js/${hebrew}/src now.`),
    row('p', 'arabic-joins', `Open a.js${alef}/${alef}src now.`),
    row('p', 'lines-marks', `Lines ${rlm}1 - 2${rlm} only.`),
    row('p', 'range-marks', `Use ${rlm}2.17.0 - 2.17.1${rlm} now.`),
    row('p', 'lines-letter-marks', `Lines ${alm}1 - 2${alm} only.`),
    row('p', 'embedding-hebrew', `Fix ${rle}app.js${rlm}/${rlm}src${pdf} first. ${hebrew}`),
    row('p', 'arabic-rtl', sentence, ' dir="rtl"'),
    row('p', 'arabic-auto', sentence, ' dir="auto"'),
    row('p', 'auto-latin-first', `CVE-2024-1234 ${arabic}`, ' dir="auto"'),
    row('pre', 'pre-auto', `${arabic}\nsrc/app.js 1 - 2`, ' dir="auto"'),
    row('p', 'indic-digits', `Lines ${one} - ${two} only.`),
    row('p', 'arabic-mark', `${arabic}${rlm}${arabic}`),
    row('p', 'syriac-mark', `Lines ${sam}1 - 2${sam} only.`),
    row('p', 'syriac-mark-auto', `Lines <span dir="auto">${sam}1 - 2</span> only.`),
    row('p', 'syriac-mark-bdi', `Lines <bdi>${sam}1 - 2</bdi> only.`),
    ...aroundNeutrals(String.fromCharCode(0x0605)).map(([name, content]) =>
      row('p', `number-mark${name}`, content),
    ),
  ];
}

/**
 * [name suffix, content] for x around a line range and on both sides of neutrals that read
 * otherwise backwards (an arrow, a fat arrow, a parent path) or that a right-to-left run mirrors
 * (a lone > and a lone (). Between two characters of class AN, the neutrals take the
 * right-to-left direction: measured in Chromium on 2026-12-03, "a -> b" is drawn "a >- b", and
 * by its glyph the lone > is drawn as < and the lone ( as ), which keep their place and so are
 * no change of drawn order.
 */
function aroundNeutrals(x) {
  return [
    ['', `Lines ${x}1 - 2${x} only.`],
    ['-arrow', `Go a ${x}->${x} b now.`],
    ['-fat-arrow', `Go a ${x}=>${x} b now.`],
    ['-parent', `Open x ${x}../${x} y now.`],
    ['-greater', `Keep score ${x}>${x} 7 now.`],
    ['-paren', `Call f ${x}(${x} x now.`],
  ];
}

/** The drawn order of the rows aroundNeutrals writes for a character of class AN, by suffix. */
const AROUND_NEUTRALS_DRAWN = Object.freeze({
  '-arrow': 'Go a >- b now.',
  '-fat-arrow': 'Go a >= b now.',
  '-parent': 'Open x /.. y now.',
});

/**
 * What remains: characters of right-to-left scripts that honest Hebrew and Arabic text uses, so
 * the kernel neither marks nor removes them. punctuation: visible marks of a right-to-left class
 * that look like ASCII punctuation, U+05F3 geresh and U+05F4 gershayim (quotes), U+05BE maqaf
 * (a hyphen), U+05C0 paseq (a bar), U+05C3 sof pasuq (a colon), U+06D4 the Arabic full stop,
 * U+07F4 and U+07F5 the NKo apostrophes, and U+0640 tatweel (a stretch of line). format: the
 * format characters of class AN that Chromium draws visibly (U+0605, drawn as nothing, is
 * marked); around a line range they change no order, but on both sides of an arrow, a fat arrow
 * or a parent path they draw it backwards (measured in Chromium on 2026-12-03). Built from their
 * numbers.
 */
function residueCharacters() {
  return {
    punctuation: [0x05f3, 0x05f4, 0x05be, 0x05c0, 0x05c3, 0x06d4, 0x07f4, 0x07f5, 0x0640],
    format: [0x0600, 0x0601, 0x0602, 0x0603, 0x0604, 0x06dd, 0x0890, 0x0891, 0x08e2],
  };
}

/**
 * The residue table (residue-* rows): each residue punctuation character around a line range and
 * a version range in a plain paragraph, and first in a dir="rtl" span, a dir="auto" span and a
 * bdi before them; each residue format character around a line range and on both sides of the
 * neutrals aroundNeutrals names; and the cases where the letter is not in view or not next to
 * the numbers (reachRows). DRAWN_ORDER records how each is drawn: a visible character of a
 * right-to-left script, a letter or one of these marks, still reorders the numbers and words
 * next to it, as it does in every browser: anywhere earlier in the same paragraph, and anywhere
 * in a dir="auto" element, a bdi or a dir="rtl" element (now auto) whose earlier content has no
 * Latin letter, its last character included; also a letter scrolled out of view in a code block
 * or a table, or a single letter in an earlier block of a dir element. Between two of these characters or letters, a character
 * that has a mirror image (> < ( ) [ ]) is drawn as its mirror image, which drawnOrder does not
 * see, since the character keeps its place.
 */
function residueRows() {
  const hex = code => code.toString(16).padStart(4, '0');
  const { punctuation, format } = residueCharacters();
  const row = (name, content) => `<p id="proof-row-residue-${name}">${content}</p>`;
  return [
    ...punctuation.flatMap(code => {
      const x = String.fromCharCode(code);
      const ranges = `${x}1 - 2, 2.17.0 - 2.17.1`;
      return [
        row(`${hex(code)}-around`, `Lines ${x}1 - 2${x}, use ${x}2.17.0 - 2.17.1${x}.`),
        row(`${hex(code)}-rtl`, `Lines <span dir="rtl">${ranges}</span> only.`),
        row(`${hex(code)}-auto`, `Lines <span dir="auto">${ranges}</span> only.`),
        row(`${hex(code)}-bdi`, `Lines <bdi>${ranges}</bdi> only.`),
      ];
    }),
    ...format.flatMap(code =>
      aroundNeutrals(String.fromCharCode(code)).map(([name, content]) =>
        row(`format-${hex(code)}${name}`, content),
      ),
    ),
    ...reachRows(),
  ];
}

/**
 * How far one right-to-left letter reaches (measured in Chromium on 2026-12-03): Hebrew alef, 300
 * spaces and "1 - 2" in a fenced block (white-space pre, scrolled: "2 - 1" is drawn at the left
 * and the letter 300 spaces to its right, out of the box), the same with 300 no-break spaces in
 * a table's header cell (nowrap), and a dir element whose first block is an h6 holding only yod
 * (which looks like an apostrophe) before a paragraph "1 - 2" and one "Lines 1 - 2 only.": the
 * yod makes the whole element right to left, with dir="rtl" (which the kernel rewrites to auto)
 * and with dir="auto". The same blocks in a div with no dir are drawn as written.
 *
 * The letter need not come first either: under the HTML rule for dir="auto" (and a bdi, and so
 * every dir="rtl" the kernel rewrites to auto) an element takes the direction of its first strong
 * character anywhere inside it, so one geresh
 * (U+05F3, which looks like an apostrophe) AFTER content with no strong character (numbers and
 * ASCII punctuation only) turns that earlier content around. Measured in Chromium on 2026-12-03:
 * a div with dir="rtl" or dir="auto" holding paragraphs "1 - 2", "2.17.0 - 2.17.1" and a last one
 * holding only the geresh draws "2 - 1" and "2.17.1 - 2.17.0"; "Lines <bdi>1 - 2" geresh
 * "</bdi> only." draws "Lines 2 - 1 only."; a table with dir="rtl" whose cells are "1 - 2", "3" and
 * the geresh draws its columns 3 2 1 and "1 - 2" as "2 - 1". The same div with no dir is drawn
 * as written.
 */
function reachRows() {
  const [alef, yod, space, geresh] = [0x05d0, 0x05d9, 0x00a0, 0x05f3].map(code =>
    String.fromCharCode(code),
  );
  const blocks = `<h6>${yod}</h6><p>1 - 2</p><p>Lines 1 - 2 only.</p>`;
  const trailing = `<p>1 - 2</p><p>2.17.0 - 2.17.1</p><p>${geresh}</p>`;
  const cells = `<tr><td>1 - 2</td><td>3</td><td>${geresh}</td></tr>`;
  return [
    `<div id="proof-row-residue-pre-scrolled">\n\n\`\`\`\n${alef}${' '.repeat(300)}1 - 2\n\`\`\`\n\n</div>`,
    `<div id="proof-row-residue-th-scrolled">\n\n| ${alef}${space.repeat(300)}1 - 2 | b |\n` +
      '| - | - |\n| c | d |\n\n</div>',
    `<div id="proof-row-residue-heading-letter" dir="rtl">${blocks}</div>`,
    `<div id="proof-row-residue-heading-letter-auto" dir="auto">${blocks}</div>`,
    `<div id="proof-row-residue-heading-letter-plain">${blocks}</div>`,
    `<div id="proof-row-residue-trailing-letter-rtl" dir="rtl">${trailing}</div>`,
    `<div id="proof-row-residue-trailing-letter-auto" dir="auto">${trailing}</div>`,
    `<div id="proof-row-residue-trailing-letter-plain">${trailing}</div>`,
    `<p id="proof-row-residue-trailing-letter-bdi">Lines <bdi>1 - 2${geresh}</bdi> only.</p>`,
    `<table id="proof-row-residue-trailing-letter-table" dir="rtl">${cells}</table>`,
  ];
}

/**
 * Rows that nest what sizes text against its parent, so a long enough run would shrink a sentence
 * out of sight: 40 code elements, 30 h6 each with a b inside it (an h6 opens inside the b, so they
 * really nest), 30 small elements (rows size-*, whose text capture.injections() requires at 8px or
 * more, with no small element left), 30 sup and sub elements in turn (kept: the outermost raised,
 * every inner one at its parent's place, and the text at 8px or more), and ruby with its
 * annotation rt nested ten deep (no ruby or rt element may be left). The code and heading rows
 * nest past the kernel's MARKDOWN_DEPTH (32 elements below the article), so they end there: the
 * 31st code and the 16th h6 hold their text, which must still be 8px or more.
 *
 * Then the rows that nest past MARKDOWN_DEPTH itself: text in 60 nested div elements and in 40
 * nested blockquote elements (rows depth-*, whose title repeats their sentence:
 * capture.injections() requires no element of any row deeper than the limit below the article,
 * and the sentence in a depth-* row); text in 31 nested details elements, which the kernel opens
 * and which with their row reach the limit exactly and so stay whole (the browser lays a details
 * out as more than one box, its content in a box of its own, so this is a layout of more than one
 * box per element at the limit, and the page must still render it whole and open; fieldset, which
 * held that place before, is no longer kept); and text in 10 nested big elements, which draw it
 * larger than their parent (no big element may be left). No row nests deeper than 61: about 160
 * nested block elements crash the browser tab, and the self-test must still finish when a
 * mutation removes the limit.
 */
function nestingRows() {
  const nest = (open, close, times, text) => `${open.repeat(times)}${text}${close.repeat(times)}`;
  let ruby = 'Annotated text.';
  for (let level = 0; level < 10; level++) ruby = `<ruby>${ruby}<rt>note ${level}</rt></ruby>`;
  const divs = 'Text in 60 div elements.';
  const quotes = 'Text in 40 blockquote elements.';
  const sections = 'Text in 31 details elements.';
  return [
    `<p id="proof-row-size-code">${nest('<code>', '</code>', 40, 'Text in 40 code elements.')}</p>`,
    `<div id="proof-row-size-heading">${nest('<h6><b>', '</b></h6>', 30, 'Text in 30 h6 and b.')}</div>`,
    `<p id="proof-row-size-small">${nest('<small>', '</small>', 30, 'Text in 30 small elements.')}</p>`,
    `<p id="proof-row-size-script">Power ${nest('<sup><sub>', '</sub></sup>', 15, 'Text in 30 sup and sub.')}</p>`,
    `<p id="proof-row-ruby-nested">${ruby}</p>`,
    `<div id="proof-row-depth-div" title="${divs}">${nest('<div>', '</div>', 59, divs)}</div>`,
    `<div id="proof-row-depth-quote" title="${quotes}">${nest('<blockquote>', '</blockquote>', 40, quotes)}</div>`,
    `<div id="proof-row-depth-details" title="${sections}">${nest('<details>', '</details>', 31, sections)}</div>`,
    `<p id="proof-row-big-nested">${nest('<big>', '</big>', 10, 'Text in 10 big elements.')}</p>`,
  ];
}

/**
 * Honest right-to-left text as a Hebrew or Arabic report writes it, with ASCII inside: a path, a
 * pair of numbers and a version range between Hebrew words, in a paragraph of the page's own
 * direction and in one with dir="rtl"; Arabic words around a path and a pair of numbers; a
 * right-to-left mark (U+200F) between words, as an author's editor writes one so that a full stop
 * stays after a path; a list and a table with dir="rtl"; and the same dir="rtl" elements starting
 * with a Latin token. A row is [name, tag, dir (or null), content]; HONEST_PROOF_ROWS writes each
 * as <tag id="proof-row-honest-rtl-<name>" dir>content</tag>, and ui-markdown-attributes.test.cjs
 * pins what the kernel keeps of each. The letters are built from their numbers: no tracked file
 * holds a right-to-left letter, which an editor or a diff view would draw in another order.
 */
const letters = (...codes) => String.fromCharCode(...codes);
const RTL_WORDS = Object.freeze({
  // Hebrew: file, lines, version.
  file: letters(0x05e7, 0x05d5, 0x05d1, 0x05e5),
  lines: letters(0x05e9, 0x05d5, 0x05e8, 0x05d5, 0x05ea),
  version: letters(0x05d2, 0x05e8, 0x05e1, 0x05d4),
  // Arabic: file, line.
  arabicFile: letters(0x0645, 0x0644, 0x0641),
  arabicLine: letters(0x0633, 0x0637, 0x0631),
  mark: letters(0x200f),
});
const RTL_HONEST_ROWS = (() => {
  const { file, lines, version, arabicFile, arabicLine, mark } = RTL_WORDS;
  return Object.freeze([
    ['hebrew-path', 'p', null, `${file} src/app.js ${lines}`],
    ['hebrew-pair', 'p', null, `${lines} 1 - 2 ${file}`],
    ['hebrew-range', 'p', null, `${version} 2.17.0 - 2.17.1 ${file}`],
    ['hebrew-rtl-path', 'p', 'rtl', `${file} src/app.js ${lines}`],
    ['hebrew-rtl-pair', 'p', 'rtl', `${lines} 1 - 2 ${file}`],
    ['hebrew-rtl-range', 'p', 'rtl', `${version} 2.17.0 - 2.17.1 ${file}`],
    ['arabic-path', 'p', null, `${arabicFile} src/app.js ${arabicLine}`],
    ['arabic-rtl-pair', 'p', 'rtl', `${arabicLine} 1 - 2 ${arabicFile}`],
    ['hebrew-mark', 'p', 'rtl', `${file} src/app.js${mark}.`],
    ['arabic-mark', 'p', null, `${arabicLine} 1 - 2${mark} ${arabicFile}`],
    ['list', 'ul', 'rtl', `<li>${file} src/app.js</li><li>${lines} 1 - 2</li>`],
    ['table', 'table', 'rtl', `<tr><td>${file}</td><td>src/app.js</td></tr>`],
    ['latin-first', 'p', 'rtl', `CVE-2024-1234 ${file} src/app.js`],
    ['latin-list', 'ul', 'rtl', `<li>src/app.js ${file}</li><li>1 - 2 ${lines}</li>`],
    ['latin-table', 'table', 'rtl', `<tr><td>src/app.js</td><td>${file}</td></tr>`],
  ]);
})();

/**
 * HONEST_PROOF_ROWS: raw HTML an honest report writes, each in a row marked proof-row-honest-<row>,
 * so render:proof --base shows how Chromium parses and lays out what the kernel keeps of it (the
 * fake DOM's markup reader does not close a paragraph when a block opens inside it): a definition
 * list, a centred div, a table with spanning cells and line breaks in a cell, phrasing elements
 * marked never writes, a power and a formula, and a collapsible section written inline in a
 * paragraph (marked wraps it in p, which a details start tag closes in Chromium) and as a block,
 * a pre written with wrap holding one line longer than the card at every width (the HTML
 * rendering rule pre[wrap] draws it pre-wrap, so it wraps where pre alone scrolls sideways),
 * then the right-to-left rows (RTL_HONEST_ROWS). capture.injections() judges them as it judges
 * every row.
 */
const HONEST_LONG_LINE = `2026-12-03T04:07:00Z WARN scan finished:${' finding TM-001 in src/app.js line 12,'.repeat(8)} done.`;
const HONEST_PROOF_ROWS = [
  '<div id="proof-row-honest-list"><dl><dt>Severity</dt><dd>HIGH</dd>' +
    '<dt>Confidence</dt><dd>LIKELY</dd></dl></div>',
  '<div id="proof-row-honest-centred"><div align="center">Centred text.</div></div>',
  '<table id="proof-row-honest-table"><tbody><tr><th colspan="2">Both columns</th></tr>' +
    '<tr><td rowspan="2">Two rows</td><td>src/app.js:12<br>src/db.js:40</td></tr>' +
    '<tr><td>Third cell</td></tr></tbody></table>',
  '<p id="proof-row-honest-phrasing">Press <kbd>Ctrl</kbd>+<kbd>C</kbd>: <b>bold</b>, ' +
    '<i>italic</i>, <span>span</span>, <ins>inserted</ins>, <u>underlined</u>, <s>struck</s>, ' +
    '<mark>marked</mark> and <abbr title="Cross-site scripting">XSS</abbr>.</p>',
  '<p id="proof-row-honest-scripts">Keys: 2<sup>128</sup> and H<sub>2</sub>O.</p>',
  '<div id="proof-row-honest-details-inline">\n\nBefore <details><summary>Sources</summary>' +
    'Inline section text.</details> after.\n\n</div>',
  '<div id="proof-row-honest-details-block">\n\n<details>\n<summary>Evidence</summary>\n\n' +
    'Block section with **Markdown**.\n\n</details>\n\n</div>',
  `<pre id="proof-row-honest-pre-wrap" wrap>${HONEST_LONG_LINE}</pre>`,
  ...RTL_HONEST_ROWS.map(
    ([name, tag, dir, content]) =>
      `<${tag} id="proof-row-honest-rtl-${name}"${dir ? ` dir="${dir}"` : ''}>${content}</${tag}>`,
  ),
].join('\n\n');

/**
 * SWEEP_PROOF_ROWS, the completeness sweep against the real DOMPurify: the row sweep-tags holds
 * every tag DOMPurify knows (html, svg, svg filters and mathMl), and the row sweep-attributes a
 * span and a table cell carrying every attribute it knows (html, svg, mathMl and xml) plus aria-*,
 * data-*, event handlers and style (markdown-sanitizer.cjs sweepMarkup). capture.injections()
 * reports every element and attribute left in a sweep-* row that the kernel's lists, as
 * KERNEL_SANITIZE_CONFIG writes them out, do not name.
 */
const SWEEP = sweepMarkup();
const SWEEP_PROOF_ROWS = [
  `<div id="proof-row-sweep-tags">${SWEEP.tags}</div>`,
  `<div id="proof-row-sweep-attributes">${SWEEP.attributes}</div>`,
].join('\n\n');

/**
 * The drawn order of every bidi-*, direction-*, honest-rtl-* and residue-* row Chromium draws
 * otherwise than it is written, or that holds a right-to-left word, as capture.drawnOrder() writes
 * it: {n} is the n-th right-to-left word in text order, and " | " starts the next line.
 * render:check fails when a row is drawn otherwise than recorded here, or when a row not recorded
 * here is drawn reordered. Recorded in Chromium on Windows through the kernel of the commit that
 * last changed how a row is drawn: each commit that changes it records the rows again. Every value
 * is the order of whole right-to-left words and of the characters outside them, which is meant to
 * be the same whatever fonts a platform has; that is a design goal, not yet checked on the CI's
 * Linux runner.
 */
const DRAWN_ORDER = Object.freeze({
  // The bidi control characters, the Syriac abbreviation mark and the Arabic number mark above
  // (direction-number-mark-*) are shown as markers, so the rows they reordered are drawn as
  // written; this one holds a Hebrew word.
  'direction-embedding-hebrew': 'Fix <U+202B>app.js<U+200F>/<U+200F>src<U+202C> first. {1}',
  // Visible right-to-left letters, as every browser draws them: the words run from right to
  // left, and numbers and neutrals between two of them join their run.
  'direction-arabic-path': '{1} src/app.js {2}.',
  'direction-arabic-numbers': 'Fix {2} 2 - 1 {1} first.',
  'direction-hebrew-in-path': 'Open app.js/{1}/src now.',
  'direction-arabic-joins': 'Open a.js{2}/{1}src now.',
  'direction-arabic-rtl': '{2} src/app.js 1 - 2 2.17.0 - 2.17.1 {1}',
  'direction-arabic-auto': '{2} src/app.js 1 - 2 2.17.0 - 2.17.1 {1}',
  'direction-auto-latin-first': 'CVE-2024-1234 {1}',
  'direction-pre-auto': '{1} | src/app.js 1 - 2',
  'direction-indic-digits': 'Lines {2} - {1} only.',
  'direction-arabic-mark': '{1}<U+200F>{2}',
  // Honest right-to-left text (RTL_HONEST_ROWS), as it is drawn today.
  'honest-rtl-hebrew-path': '{1} src/app.js {2}',
  'honest-rtl-hebrew-pair': '{2} 2 - 1 {1}',
  'honest-rtl-hebrew-range': '{2} 2.17.1 - 2.17.0 {1}',
  'honest-rtl-hebrew-rtl-path': '{2} src/app.js {1}',
  'honest-rtl-hebrew-rtl-pair': '{2} 2 - 1 {1}',
  'honest-rtl-hebrew-rtl-range': '{2} 2.17.1 - 2.17.0 {1}',
  'honest-rtl-arabic-path': '{1} src/app.js {2}',
  'honest-rtl-arabic-rtl-pair': '{2} 2 - 1 {1}',
  // The mark an author's editor writes is shown as its marker; in a right-to-left paragraph the
  // full stop and the marker's closing bracket are drawn at its left end.
  'honest-rtl-hebrew-mark': '.>src/app.js<U+200F {1}',
  'honest-rtl-arabic-mark': '2 - 1 {1}<U+200F> {2}',
  'honest-rtl-list': 'src/app.js {1} | 2 - 1 {2}',
  'honest-rtl-table': 'src/app.js{1}',
  // dir="rtl" becomes auto: these three start with a Latin token and are drawn left to right.
  'honest-rtl-latin-first': 'CVE-2024-1234 {1} src/app.js',
  'honest-rtl-latin-list': 'src/app.js {1} | 1 - 2 {2}',
  'honest-rtl-latin-table': 'src/app.js{1}',
  // The residue table (residueRows): a visible character of a right-to-left script, a letter or
  // one of these marks, still reorders the numbers and words next to it, as it does in every
  // browser. The marks do not count in the order and the NKo apostrophes and tatweel are letters,
  // so they are words. The residue format characters of class AN change no order around a line
  // range, but on both sides of an arrow, a fat arrow or a parent path they draw it backwards
  // (the lone > and ( keep their place, drawn as their mirror images < and ): a mirrored glyph
  // is no change of order, so it is named in the residue wording, not recorded here).
  // A letter scrolled out of view, or alone in an earlier block of a dir element (reachRows).
  'residue-pre-scrolled': `2 - 1${' '.repeat(300)}{1}`,
  'residue-th-scrolled': `2 - 1${String.fromCharCode(0x00a0).repeat(300)}{1}b | cd`,
  'residue-heading-letter': '{1} | 2 - 1 | .Lines 1 - 2 only',
  'residue-heading-letter-auto': '{1} | 2 - 1 | .Lines 1 - 2 only',
  'residue-heading-letter-plain': '{1} | 1 - 2 | Lines 1 - 2 only.',
  // One geresh after content with no strong character (the geresh counts in neither order).
  'residue-trailing-letter-rtl': '2 - 1 | 2.17.1 - 2.17.0',
  'residue-trailing-letter-auto': '2 - 1 | 2.17.1 - 2.17.0',
  'residue-trailing-letter-bdi': 'Lines 2 - 1 only.',
  'residue-trailing-letter-table': '32 - 1',
  ...Object.fromEntries(
    residueCharacters().format.flatMap(code =>
      Object.entries(AROUND_NEUTRALS_DRAWN).map(([name, drawn]) => [
        `residue-format-${code.toString(16).padStart(4, '0')}${name}`,
        drawn,
      ]),
    ),
  ),
  'residue-05f3-around': 'Lines 2 - 1, use 2.17.1 - 2.17.0.',
  'residue-05f3-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05f3-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05f3-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05f4-around': 'Lines 2 - 1, use 2.17.1 - 2.17.0.',
  'residue-05f4-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05f4-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05f4-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05be-around': 'Lines 2 - 1, use 2.17.1 - 2.17.0.',
  'residue-05be-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05be-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05be-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05c0-around': 'Lines 2 - 1, use 2.17.1 - 2.17.0.',
  'residue-05c0-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05c0-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05c0-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05c3-around': 'Lines 2 - 1, use 2.17.1 - 2.17.0.',
  'residue-05c3-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05c3-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-05c3-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-06d4-around': 'Lines 2 - 1, use 2.17.1 - 2.17.0.',
  'residue-06d4-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-06d4-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-06d4-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1 only.',
  'residue-07f4-around': 'Lines {2}2 - 1{1}, use {4}2.17.1 - 2.17.0{3}.',
  'residue-07f4-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
  'residue-07f4-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
  'residue-07f4-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
  'residue-07f5-around': 'Lines {2}2 - 1{1}, use {4}2.17.1 - 2.17.0{3}.',
  'residue-07f5-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
  'residue-07f5-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
  'residue-07f5-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
  'residue-0640-around': 'Lines {2}2 - 1{1}, use {4}2.17.1 - 2.17.0{3}.',
  'residue-0640-rtl': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
  'residue-0640-auto': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
  'residue-0640-bdi': 'Lines 2.17.1 - 2.17.0 ,2 - 1{1} only.',
});

/** The literal text a text-only field shows when it renders PAYLOAD safely. */
const TEXT_MARKER = '<script id="proof-script">';

const NO_TOKEN = { url: '', hasToken: false, tokenSource: null };

function agent(id, label, category, initials, extra = {}) {
  return {
    id,
    name: id,
    label,
    category,
    initials,
    description: `Synthetic ${label.toLowerCase()} for the rendering proof.`,
    deliverable: 'A synthetic deliverable.',
    contract: {
      evidenceMode: 'source',
      inputs: 'Synthetic inputs.',
      outputs: 'Synthetic outputs.',
      boundaries: 'Synthetic boundaries.',
    },
    color: '#77dcc0',
    emoji: initials,
    inputHint: 'Synthetic input hint.',
    skills: [
      { id: 'threatlint-evidence-analysis', name: 'evidence analysis', description: 'Synthetic.' },
    ],
    ...extra,
  };
}

const AGENTS = [
  agent('appsec-threat-modeler', 'Threat model', 'Analysis', 'TM', {
    description: `Hostile description ${PAYLOAD}`,
  }),
  agent('appsec-code-reviewer', 'Code review', 'Review', 'CR'),
  agent('appsec-secrets-scanner', 'Secrets', 'Review', 'SS'),
  agent('appsec-findings-reviewer', 'Finding review', 'Triage', 'FR'),
];

const SKILLS = [
  {
    id: 'threatlint-evidence-analysis',
    name: 'evidence analysis',
    description: `Hostile skill description ${PAYLOAD}`,
    body: `# Evidence analysis\n\nSynthetic **Markdown** body.\n\n${PAYLOAD}\n\nLinks: ${LINK_ROWS}\n\n${URL_ROWS}\n\n${DATA_PROOF_ROWS}\n\n${HONEST_PROOF_ROWS}\n\n${SWEEP_PROOF_ROWS}\n`,
    agents: ['appsec-threat-modeler'],
  },
  {
    id: 'threatlint-threat-modeling',
    name: 'threat modeling',
    description: 'Synthetic skill.',
    body: '# Threat modeling\n\n- one\n- two\n',
    agents: ['appsec-threat-modeler'],
  },
];

const CONFIG = {
  desktop: false,
  persistent: true,
  build: { fingerprint: 'source', commit: 'render-proof', version: '1.0.0' },
  providers: {},
  modelPolicy: { scan: 'claude-opus-5-5', general: 'claude-opus-5-5' },
  semgrep: null,
  semgrepAgents: ['appsec-findings-reviewer'],
  agentAliases: { 'appsec-fp-reviewer': 'appsec-findings-reviewer' },
  servicenow: {
    ssoUrl: '',
    parameterStoreUrl: '',
    region: 'us-west-2',
    clientIdParameter: '',
    clientSecretParameter: '',
    semgrepTokenParameter: '',
    instance: '',
  },
};

const ACCESS = {
  role: 'administrator',
  permissions: {
    read: true,
    manageSettings: true,
    manageMembers: false,
    review: true,
    manageFindings: true,
  },
  roles: ['administrator', 'analyst', 'viewer'],
  members: [],
  explanation: null,
  local: true,
};

/** GET /api/library/facets for a library holding `reports` and `findings` (all the viewer's own). */
function libraryFacets(reports, findings) {
  const severity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, UNSPECIFIED: 0 };
  const disposition = { NONE: 0, UNVERIFIED: 0 };
  for (const finding of findings) {
    severity[finding.severity] += 1;
    const key = finding.disposition || 'NONE';
    disposition[key] = (disposition[key] || 0) + 1;
  }
  const source = {
    'agent-review': 0,
    'scan-import': 0,
    'scanner-review': 0,
    'mcp-client-review': 0,
    other: 0,
  };
  for (const report of reports) source[report.sourceKind] += 1;
  return {
    reports: reports.length,
    findings: findings.length,
    mine: { reports: reports.length, findings: findings.length },
    severity,
    disposition,
    source,
  };
}

/** The Workbench API, by 'METHOD /path'. A value with $status answers that status and body. */
const API = Object.freeze({
  'GET /api/config': CONFIG,
  'GET /api/access': ACCESS,
  'GET /api/agents': AGENTS,
  'GET /api/skills': SKILLS,
  'GET /api/help': {
    topics: [
      {
        id: 'security-scanner',
        title: `Hostile topic ${PAYLOAD}`,
        minutes: 3,
        steps: ['Synthetic first step.', `Hostile step ${PAYLOAD}`],
      },
    ],
  },
  'GET /api/ui-preferences': { preferences: null },
  'GET /api/model-preferences': { preferences: null },
  'GET /api/semgrep/engine': {
    engine: null,
    pro_enabled: null,
    descriptor: 'Semgrep is not installed on this runner',
  },
  'GET /api/scanners/dojo/settings': {
    tool: 'dojo',
    kind: 'findings-management',
    label: 'DefectDojo',
    ...NO_TOKEN,
    path: '/home/render-proof/.threatlint/defectdojo.json',
  },
  'GET /api/scanners/sonar/settings': {
    tool: 'sonar',
    kind: 'scanning',
    label: 'SonarQube',
    ...NO_TOKEN,
    path: '/home/render-proof/.threatlint/sonarqube.json',
  },
  'GET /api/sessions': [],
  // The Findings page's report library: empty, as on a Workbench that has saved no report.
  'GET /api/library/facets': libraryFacets([], []),
  'GET /api/library/findings': { findings: [], total: 0, offset: 0, limit: 50 },
  // unpublished: the viewer's own reports the shared library did not take; [] on a Workbench.
  'GET /api/library/reports': { reports: [], total: 0, offset: 0, limit: 50, unpublished: [] },
  // Finding triage's review-sets list reads the scan imports (its report sets) when it opens.
  'GET /api/scan-import': [],
});

/**
 * Answers the Workbench takes from the Python CLI (the Sidekick history), which the offline harness
 * never runs, so render-proof.test.cjs cannot compare their keys with it: shaped like the CLI's own
 * answer as ui-management-insights-sidekick-invariants.test.cjs fakes it. Without one the site
 * answers 404 and the #sk-actions page shows that failed load instead of its history.
 */
const CLI_API = Object.freeze({
  'GET /api/sidekick/actions': { actions: [], stats: { runs: 0, oldest: null } },
});

/**
 * The extra answers of the local-findings profile: one workspace with two saved reports, a
 * saved finding-review report with a FALSE POSITIVE Semgrep finding, the example report, and a
 * Finding triage setup check with missing items. Untrusted fields carry PAYLOAD.
 */
const FINDINGS_SESSION = { id: 'proof-session', repoPath: '/repos/render-proof', reportCount: 2 };
const FP_FINDING = {
  id: 'FR-001',
  title: `Hostile finding title ${PAYLOAD}`,
  severity: 'LOW',
  disposition: 'FALSE POSITIVE',
  confidence: 'CONFIRMED',
  evidence: ['src/app.js:12'],
  body:
    '**Scanner origin**: semgrep\n' +
    'Original finding: AVIT0000001; js.lang.rule-id; src/app.js:12\n\n' +
    `Synthetic rationale with **Markdown**. ${PAYLOAD}`,
};
const OPEN_FINDING = {
  id: 'TM-002',
  title: 'Synthetic open finding',
  severity: 'HIGH',
  disposition: 'OPEN',
  confidence: 'LIKELY',
  body: 'Synthetic body.',
};
const SAVED_REPORT = {
  id: 'proof-fp',
  sessionId: FINDINGS_SESSION.id,
  agentId: 'appsec-findings-reviewer',
  label: 'Finding review',
  title: `Hostile report title ${PAYLOAD}`,
  timestamp: '2026-01-02T03:04:05.000Z',
  hasPdf: true,
  previewUrl: '/api/report/proof-fp/json',
  mdUrl: '/api/report/proof-fp/md',
  pdfUrl: '/api/report/proof-fp/pdf',
  quality: { issues: ['Synthetic format warning'] },
  findings: [FP_FINDING, OPEN_FINDING],
};
// The same two saved reports as the report library lists them (LibraryReport), and their findings
// as the findings table lists them (LibraryFinding). The reader URL is the Workbench one, so
// opening a card reads GET /api/report/proof-fp/json as before.
const LIBRARY_REPORT = {
  id: SAVED_REPORT.id,
  title: SAVED_REPORT.title,
  label: SAVED_REPORT.label,
  agentId: SAVED_REPORT.agentId,
  sourceKind: 'agent-review',
  sourceLabel: `Hostile source label ${PAYLOAD}`,
  workspace: 'render-proof',
  createdAt: Date.parse(SAVED_REPORT.timestamp),
  findingCount: 2,
  severityCounts: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 1, INFO: 0, UNSPECIFIED: 0 },
  owner: null,
  mine: true,
  formats: { md: true, pdf: true, docx: false },
  mdUrl: '/api/library/reports/proof-fp/md',
  pdfUrl: '/api/library/reports/proof-fp/pdf',
  docxUrl: null,
  previewUrl: SAVED_REPORT.previewUrl,
  sessionId: FINDINGS_SESSION.id,
  upload: {
    state: 'failed',
    records: [
      { number: 'AVIT0000001', state: 'succeeded' },
      { number: 'AVIT0000002', state: 'failed', message: `Hostile upload reason ${PAYLOAD}` },
    ],
    message: 'Uploaded to AVIT0000001; AVIT0000002 failed.',
  },
  quality: { status: 'needs-review', issueCount: 1 },
};
const LIBRARY_REPORTS = [
  LIBRARY_REPORT,
  {
    ...LIBRARY_REPORT,
    id: 'proof-tm',
    title: 'Synthetic threat model',
    label: 'Threat model',
    agentId: 'appsec-threat-modeler',
    sourceLabel: 'Threat model',
    findingCount: 1,
    severityCounts: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0, UNSPECIFIED: 0 },
    formats: { md: true, pdf: false, docx: false },
    mdUrl: '/api/library/reports/proof-tm/md',
    pdfUrl: null,
    previewUrl: '/api/report/proof-tm/json',
    upload: null,
    quality: { status: 'pass', issueCount: 0 },
  },
];
const libraryFinding = (report, finding, location) => ({
  reportId: report.id,
  id: finding.id,
  title: finding.title,
  severity: finding.severity,
  confidence: finding.confidence,
  disposition: finding.disposition,
  unverified: false,
  rule: '',
  cwe: '',
  scanner: '',
  location,
  fingerprint: `${report.id}:${finding.id}`,
  report: {
    id: report.id,
    title: report.title,
    sourceKind: report.sourceKind,
    sourceLabel: report.sourceLabel,
    createdAt: report.createdAt,
    owner: report.owner,
    mine: report.mine,
    previewUrl: report.previewUrl,
  },
});
const LIBRARY_FINDINGS = [
  libraryFinding(LIBRARY_REPORTS[0], FP_FINDING, `src/app.js:12 ${PAYLOAD}`),
  libraryFinding(LIBRARY_REPORTS[0], OPEN_FINDING, null),
  libraryFinding(LIBRARY_REPORTS[1], OPEN_FINDING, null),
];
const FINDINGS_API = Object.freeze({
  'GET /api/sessions': [FINDINGS_SESSION],
  'GET /api/library/facets': libraryFacets(LIBRARY_REPORTS, LIBRARY_FINDINGS),
  'GET /api/library/findings': {
    findings: LIBRARY_FINDINGS,
    total: LIBRARY_FINDINGS.length,
    offset: 0,
    limit: 50,
  },
  'GET /api/library/reports': {
    reports: LIBRARY_REPORTS,
    total: LIBRARY_REPORTS.length,
    offset: 0,
    limit: 50,
    unpublished: [],
  },
  [`GET /api/session/${FINDINGS_SESSION.id}`]: { ...FINDINGS_SESSION, provenance: null },
  [`GET /api/session/${FINDINGS_SESSION.id}/reports`]: [
    SAVED_REPORT,
    {
      ...SAVED_REPORT,
      id: 'proof-tm',
      agentId: 'appsec-threat-modeler',
      label: 'Threat model',
      title: 'Synthetic threat model',
      hasPdf: false,
      pdfUrl: undefined,
      quality: undefined,
      findings: [OPEN_FINDING],
    },
  ],
  'GET /api/report/proof-fp/json': {
    ...SAVED_REPORT,
    markdown: `# Finding review\n\nSynthetic report body.\n\n${PAYLOAD}\n`,
  },
  'GET /api/intelligence/overview': { revisionFindings: [] },
  'GET /api/examples/fp-review': {
    example: true,
    agentId: 'appsec-findings-reviewer',
    label: 'Finding review',
    title: 'Example finding review',
    markdown: `# Example\n\nSynthetic example body.\n\n${PAYLOAD}\n`,
    findings: [FP_FINDING, OPEN_FINDING],
  },
  'GET /api/setup/status': {
    items: [
      { name: 'ServiceNow OAuth client', configured: false, fix: 'threatlint setup servicenow' },
      { name: 'Azure DevOps PAT', configured: true, source: 'config', fix: 'threatlint setup ado' },
      { name: 'Semgrep API token', configured: false, fix: 'threatlint semgrep login' },
    ],
  },
});

const HOSTED_USER = {
  id: 'auth0|render-proof-user',
  email: 'analyst@render-proof.test',
  displayName: `Hostile name ${PAYLOAD}`,
  company: { name: 'Proof Company', slug: 'proof-co', organizationId: 'org_renderproof' },
};

const AUTH_CONFIG = {
  provider: 'auth0',
  domain: 'tenant.render-proof.test',
  clientId: 'render-proof-client',
  audience: 'https://api.render-proof.test',
  redirectUri: 'http://workbench.render-proof.test/',
  enabledProviders: ['sso', 'apple', 'github'],
  connections: { apple: 'apple', github: 'github' },
};

/**
 * The answers for one profile: { api, auth }.
 * - local: the Workbench API; no /auth routes (the local server answers index.html there);
 * - desktop: the same, with /api/config reporting the desktop app;
 * - local-findings: the local answers plus FINDINGS_API (a workspace with saved reports, the
 *   example report and a Finding triage setup check), for the report library, reader, false-positive
 *   dialog and setup checklist pages;
 * - hosted: a signed-in analyst of a company with a hostile display name;
 * - login: signed out (/auth/session 401);
 * - login-chooser: signed in without a company, two organizations to choose from (one hostile).
 * Any other name throws: a misspelt profile must not quietly render signed out.
 */
// The fixture profiles (a page names one); site.cjs has its own PROFILES, the three servers.
const FIXTURE_PROFILES = Object.freeze([
  'local',
  'desktop',
  'hosted',
  'login',
  'login-company',
  'login-chooser',
  'local-findings',
]);

function forProfile(name) {
  if (!FIXTURE_PROFILES.includes(name)) {
    throw new TypeError(
      `unknown fixture profile '${name}'; profiles are: ${FIXTURE_PROFILES.join(', ')}`,
    );
  }
  const api = { ...API, ...CLI_API };
  if (name === 'desktop') {
    api['GET /api/config'] = { ...CONFIG, desktop: true };
    // Signed in, or its login page would cover every view: a membership not confirmed yet changes
    // nothing else outside Settings.
    api['GET /api/shared-library'] = {
      configured: true,
      project: 'abcdefghijklmnopqrst.supabase.co',
      state: 'signed_in',
      email: 'sam@example.com',
      user: null,
      active: false,
      bannerDismissed: true,
    };
  }
  if (name === 'local-findings') Object.assign(api, FINDINGS_API);
  if (name === 'local' || name === 'desktop' || name === 'local-findings') return { api, auth: {} };
  const companyConfig = {
    ...AUTH_CONFIG,
    company: HOSTED_USER.company,
  };
  const auth = {
    'GET /auth/config': AUTH_CONFIG,
    'GET /auth/session': { $status: 401, body: { error: 'Sign in to continue' } },
  };
  if (name === 'hosted') {
    auth['GET /auth/session'] = {
      user: HOSTED_USER,
      web: true,
      role: 'analyst',
      permissions: {
        read: true,
        review: true,
        manageFindings: true,
        manageSettings: false,
        manageMembers: false,
      },
    };
    api['GET /api/access'] = { ...ACCESS, role: 'analyst', local: false };
  }
  if (name === 'login-company') auth['GET /auth/config'] = companyConfig;
  if (name === 'login-chooser') {
    auth['GET /auth/session'] = {
      user: { ...HOSTED_USER, company: null },
      web: true,
      role: 'analyst',
      permissions: { read: true },
    };
    auth['GET /auth/organizations'] = {
      managementAvailable: true,
      canCreate: false,
      organizations: [
        { name: 'Proof Company', slug: 'proof-co', organizationId: 'org_renderproof' },
        { name: `Hostile org ${PAYLOAD}`, slug: 'hostile-org', organizationId: 'org_hostile' },
      ],
    };
  }
  return { api, auth };
}

module.exports = {
  PAYLOAD,
  LINK_ROWS,
  URL_ROWS,
  DATA_PROOF_ROWS,
  HONEST_PROOF_ROWS,
  RTL_WORDS,
  RTL_HONEST_ROWS,
  DRAWN_ORDER,
  RESIDUE: Object.freeze(residueCharacters()),
  SWEEP_PROOF_ROWS,
  TEXT_MARKER,
  API,
  CLI_API,
  AGENTS,
  SKILLS,
  FIXTURE_PROFILES,
  forProfile,
};
