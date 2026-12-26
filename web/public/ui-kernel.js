/* global marked, DOMPurify */
'use strict';

/**
 * The front end's shared kernel: the helpers that were copied from script to script, in one
 * place. It loads after /vendor/purify.js and before every script that uses it, and exposes one
 * frozen namespace, window.ThreatlintKernel, with nothing else on window and no state:
 *
 * - el(tag, className, text): a new element; text only ever goes through textContent.
 * - button(label, className, action, ariaLabel): a type=button element that runs action on click,
 *   with aria-label only when ariaLabel is given (the form operations, review-source, insights
 *   and scan-import share; scripts with another signature keep their own).
 * - modelName(id): a model ID as a person calls it (claude-opus-5-6 is Claude Opus 5.6), or the ID
 *   itself when it has no such name.
 * - toast(message, error): dispatches threatlint:toast with the detail { message, error }, exactly
 *   as the caller passes them (error stays undefined when omitted).
 * - renderReportMarkdown(container, text) and renderChatMarkdown(container, text): the only
 *   place model or report Markdown becomes markup. One implementation, two named entry points,
 *   each bound to a frozen policy record that carries its name: the report reader keeps in-page
 *   # links, chat removes them. A link written https:// that checkedHttpsUrl also accepts opens
 *   in a new window without a referrer; every other link loses its href. DOMPurify keeps only
 *   the elements and attributes MARKDOWN_TAGS and MARKDOWN_ATTRIBUTES name. No element keeps a
 *   class except the language-<word> marked writes on the code of a fenced block, so untrusted
 *   text cannot borrow the stylesheets' classes, every id starts user-content- and no element
 *   keeps a name. Every details is shown open. Every bidi control character (the twelve with
 *   the Unicode property Bidi_Control), and the format characters U+070F and U+0605, is shown
 *   as a visible marker, such as <U+202E> or <U+061C>, in the text and titles, and dir="rtl" in
 *   any letter case becomes dir="auto".
 *   No element lies more than MARKDOWN_DEPTH levels below the container: deeper structure becomes
 *   the text of the element at that level. Without marked or DOMPurify, or when either or one of
 *   the kernel's passes throws, the text is shown as text (a throw also writes one fixed
 *   console.warn), with each bidi control character shown as its marker.
 * - checkedHttpsUrl(value) and checkedPlainHttpsUrl(value): the only rules for which value may
 *   become the target of a link that leaves the page. Each returns the URL parser's normalized
 *   href, or '' when it refuses: the first accepts an absolute https URL with no username or
 *   password, the second also refuses a query and a fragment. They build nothing and use only
 *   URL, and the value is coerced by new URL(value) exactly as the checks they replace did (an
 *   array from JSON is accepted). Rules with one user (the ServiceNow record path, the fix pull
 *   request path) stay in the script that owns them.
 *
 * Everything reads document, window, marked and DOMPurify when it is called, never at load.
 * Scripts name the namespace as window.ThreatlintKernel and bind what they use once, as the
 * first statement of their own function. There is deliberately no fetch here: each script
 * resolves the profile's transport at the call (see web/tests/ui-kernel-architecture.test.cjs).
 */
(() => {
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = String(text);
    return node;
  }
  function button(label, className, action, accessibleLabel) {
    const node = el('button', className, label);
    node.type = 'button';
    if (accessibleLabel) node.setAttribute('aria-label', accessibleLabel);
    node.addEventListener('click', action);
    return node;
  }
  const BRANDS = { gpt: 'GPT-', gemini: 'Gemini ', grok: 'Grok ' };
  function modelName(id) {
    const text = String(id || '');
    const word = value => (value ? ` ${value[0].toUpperCase()}${value.slice(1)}` : '');
    // Also as Bedrock writes it: us.anthropic.claude-opus-5-6-20261101-v1:0.
    const claude =
      /^(?:(?:[a-z]+\.)?anthropic\.)?claude-([a-z]+)-(\d{1,2})(?:-(\d{1,2}))?(?:-\d{8})?(?:-v\d+(?::\d+)?)?$/.exec(
        text,
      );
    if (claude) return `Claude${word(claude[1])} ${claude[2]}${claude[3] ? `.${claude[3]}` : ''}`;
    const other = /^(gpt|gemini|grok)-(\d+(?:\.\d+)?)(?:-([a-z]+))?$/.exec(text);
    return other ? `${BRANDS[other[1]]}${other[2]}${word(other[3])}` : text;
  }
  function toast(message, error) {
    document.dispatchEvent(new CustomEvent('threatlint:toast', { detail: { message, error } }));
  }

  // The two Markdown policies. A later cache of rendered output must key on the policy's name.
  const REPORT = Object.freeze({ name: 'report', fragmentLinks: true });
  const CHAT = Object.freeze({ name: 'chat', fragmentLinks: false });

  // The one class the Markdown renderer writes: marked puts language-<word> on the code element of
  // a fenced block. The only language- class the stylesheets style is language-scan-prose
  // (white-space, overflow-wrap and font-family only; pinned in ui-markdown-attributes.test.cjs).
  const RENDERER_CLASS = /^language-\S+$/;
  /** Whether element carries exactly the class the renderer itself writes, and on its element. */
  function rendererClass(element) {
    return element.localName === 'code' && RENDERER_CLASS.test(element.getAttribute('class'));
  }

  // How many elements deep untrusted Markdown may nest below its container. Chromium crashes the
  // tab somewhere between about 160 and 200 nested block elements, with or without the
  // stylesheets: "> " written 200 times and a word (411 bytes) is enough, and so are a list nested
  // 100 levels and raw div nested 200 deep. Honest reports nest lists and quotes a handful of
  // levels. An element the browser lays out as two boxes (a details, whose content has a box of
  // its own) uses that margin up twice as fast, so the rendering proof nests details to the limit
  // itself.
  const MARKDOWN_DEPTH = 32;

  /**
   * Replaces the children of every element MARKDOWN_DEPTH levels below container that still has
   * element children with that element's text, so the words stay and the structure below ends.
   * The walk is iterative, since a fragment may nest as deep as the HTML parser allows (512
   * levels), and reads no layout.
   */
  function endNestingAtDepth(container) {
    const pending = [[container, 0]];
    while (pending.length) {
      const [parent, level] = pending.pop();
      for (const child of parent.children) {
        if (level + 1 < MARKDOWN_DEPTH) {
          pending.push([child, level + 1]);
        } else if (child.firstElementChild) {
          const words = child.textContent;
          child.textContent = words;
        }
      }
    }
  }

  // What untrusted Markdown may keep. DOMPurify removes every element and attribute not named
  // here, and an element's text stays (KEEP_CONTENT), so a name a DOMPurify upgrade adds is refused
  // until it is listed. The first group of each list is what marked writes on an element that
  // stays; every other name is reviewed, with why it may stay, in ui-markdown-attributes.test.cjs
  // (KEPT_UNWRITTEN_TAGS, KEPT_ATTRIBUTES), whose rows (NARROWED_ROWS, SURVIVOR_*_ROWS,
  // SIZING_ROWS) and the rendering proof's hold the measures. Left off on purpose:
  // - img, the media elements, background, src and srcset: request their URL at load, unasked.
  // - input (marked's task-list box), button, dialog and the other form controls: dress as the
  //   application's own controls.
  // - hidden, popover, open and the popover targets: hide text or take it out of its box.
  // - color, bgcolor, font and marquee: paint text in the page's own background colour, or move it.
  // - rp, canvas, meter, progress and template: hold text the browser never shows.
  // - small, ruby with its rt, and big: drawn smaller or larger than their parent, so a nested run
  //   shrinks a sentence out of sight or blows it up (styles.css floors code, h5, h6, sup and sub).
  // - nobr: its line never wraps, so a finding card cuts it off.
  // - role, inert and tabindex: an alert or a control to assistive technology, hidden from it and
  //   from find in page, or a place in the focus order ahead of the page's controls.
  // - size, height, width and border: a rule or a table millions of pixels tall or wide pushes
  //   everything after it out of reach.
  // - style: positions, hides or resizes text with no class at all.
  // - for, headers and every aria-*: they name an element by its id as written.
  // - every data-*: the page's scripts select by [data-view], [data-go-view] and [data-tip].
  // - name: on details it makes an exclusive group, so text could fold another section away.
  // - the landmarks header, footer, main, nav, aside, search and section: they carry the page's
  //   own structure to assistive technology, and meet the bare nav and main rules of styles.css.
  // - the form group fieldset, legend, label and output: no rendering of its own outside a form.
  // - area and map: they work only through an img usemap, so an area's href is a link no reader
  //   can reach.
  // - download: on a kept in-page # link it saves the Workbench's own page under a file name the
  //   text chooses; no honest report needs it.
  // - every attribute that acts only on an element not kept (alt, src, checked, disabled, and
  //   those of the form controls, media, button, font, track, script, link and area), or only in
  //   a shadow tree or an editable element, which a fragment can make neither.
  // - bdo: its one use is a bidi override, which draws a path or a finding id backwards (the same
  //   override written as a character is shown as a marker: showDirectionMarks). dir stays,
  //   and dir="rtl" becomes dir="auto" (see writeMarkdown).
  // A removed element's text stays, except a template's, an audio's and a video's, which DOMPurify
  // drops with them and the browser never showed.
  const MARKDOWN_TAGS = Object.freeze([
    ...['a', 'blockquote', 'br', 'code', 'del', 'em', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6'],
    ...['hr', 'li', 'ol', 'p', 'pre', 'strong', 'table', 'tbody', 'td', 'th', 'thead', 'tr'],
    ...['ul'],
    // DOMPurify's walk root: leaving it off sends every call through _sanitizeDisallowedNode's
    // clone-the-root branch.
    ...['body'],
    ...['abbr', 'acronym', 'address', 'article', 'b', 'bdi', 'blink'],
    ...['caption', 'center', 'cite', 'col', 'colgroup', 'content', 'data', 'dd', 'decorator'],
    ...['dfn', 'dir', 'div', 'dl', 'dt', 'element', 'figcaption', 'figure', 'head', 'hgroup'],
    ...['html', 'i', 'ins', 'kbd', 'mark', 'menu', 'menuitem', 'picture', 'q', 's'],
    ...['samp', 'shadow', 'slot', 'spacer', 'span', 'strike', 'tfoot', 'time', 'tt', 'u'],
    ...['var', 'wbr'],
    // A collapsible section, which the pass at the end of writeMarkdown always opens.
    ...['details', 'summary'],
    // A power or a formula. styles.css draws them at 0.83em, never under 8px, and one inside
    // another at its parent's size and place, so a nested run neither shrinks nor climbs.
    ...['sup', 'sub'],
  ]);
  const MARKDOWN_ATTRIBUTES = Object.freeze([
    ...['align', 'class', 'href', 'start', 'title'],
    ...['cellpadding', 'cellspacing', 'cite', 'clear', 'colspan', 'datetime', 'dir'],
    ...['draggable', 'hreflang', 'id', 'lang', 'noshade', 'nowrap', 'pubdate'],
    ...['radiogroup', 'rel', 'rev', 'reversed', 'rowspan', 'scope', 'span', 'summary'],
    ...['translate', 'type', 'valign', 'value', 'wrap', 'xmlns'],
  ]);

  // The one sentence written when Markdown cannot be rendered: never the text, never the error's
  // message, since both can carry what the hostile text put there.
  const UNRENDERED = 'ThreatLint could not render this Markdown, so it is shown as plain text.';

  // The bidi control characters, exactly the twelve with the Unicode property Bidi_Control
  // (U+061C, U+200E, U+200F, U+202A to U+202E and U+2066 to U+2069), are invisible and set the
  // direction text is drawn in. An override draws a path written backwards as src/app.js; measured
  // in Chromium, a right-to-left mark (U+200F or U+061C) on both sides of a slash inside an
  // embedding, an isolate, dir or bdi draws "app.js/src" as "src/app.js", and one on both sides of
  // "1 - 2" draws "2 - 1", with no visible sign. bdo is not kept, but the characters pass marked,
  // DOMPurify and the kernel's other passes, as a reference or raw, even in code. Each becomes a
  // visible marker, <U+XXXX> with at least four hexadecimal digits, in the text and titles of
  // rendered Markdown and in the plain-text fallback. The left-to-right ones cannot reorder Latin
  // text on this left-to-right page; they are marked too, so the set is one closed Unicode
  // property. Two format characters more are marked, each drawn as nothing visible while it
  // changes the drawn order: the Syriac abbreviation mark U+070F, of class AL, which Chromium
  // draws 0.3px wide while it draws "1 - 2" around it as "2 - 1", and the Arabic number mark
  // above U+0605, of class AN, drawn 0px wide, which on both sides of "a -> b" draws it
  // "a >- b". The other format characters of a right-to-left class are drawn visibly, and stay
  // (RTL_FORMAT in ui-markdown-attributes.test.cjs). dir="rtl" becomes auto in writeMarkdown.
  // The patterns name the property and build U+070F
  // and U+0605 from their numbers, so the source holds no invisible character; the one that
  // tests has no g flag, since a global pattern carries lastIndex from one text node or title to
  // the next. One read of textContent (native in the browser) spares the walk when no text holds
  // one.
  const DIRECTION_CHARACTERS = `[\\p{Bidi_Control}${String.fromCharCode(0x070f, 0x0605)}]`;
  const DIRECTION_MARKS = new RegExp(DIRECTION_CHARACTERS, 'gu');
  const HAS_DIRECTION_MARK = new RegExp(DIRECTION_CHARACTERS, 'u');
  /** value as a string, each direction character written as its visible marker. */
  function shownDirectionMarks(value) {
    return String(value).replace(
      DIRECTION_MARKS,
      character => `<U+${character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`,
    );
  }
  /** The plain-text fallback's text: null and undefined stay as they are (no text). */
  function plainText(text) {
    return text == null ? text : shownDirectionMarks(text);
  }
  /** Marks each DIRECTION_CHARACTERS character in the text nodes and titles below container. */
  function showDirectionMarks(container) {
    if (HAS_DIRECTION_MARK.test(container.textContent)) {
      for (const element of [container, ...container.querySelectorAll('*')]) {
        for (const node of element.childNodes) {
          if (node.nodeType === 3 && HAS_DIRECTION_MARK.test(node.data))
            node.data = shownDirectionMarks(node.data);
        }
      }
    }
    for (const element of container.querySelectorAll('[title]')) {
      const title = element.getAttribute('title');
      if (HAS_DIRECTION_MARK.test(title)) element.setAttribute('title', shownDirectionMarks(title));
    }
  }

  function renderMarkdown(policy, container, text) {
    if (!window.marked || !window.DOMPurify) {
      container.textContent = plainText(text);
      return;
    }
    // marked overflows its stack on Markdown nested thousands of levels deep ("> " written 6000
    // times), and the sanitiser or a pass below may throw too. The text is then shown as text,
    // as without marked, and whatever markup was half written goes with the old children.
    try {
      writeMarkdown(policy, container, text);
    } catch {
      container.textContent = plainText(text);
      console.warn(UNRENDERED);
    }
  }

  function writeMarkdown(policy, container, text) {
    // A fresh configuration object, with fresh lists, on every call: nothing DOMPurify keeps can
    // be shared. No USE_PROFILES: DOMPurify lets a profile override ALLOWED_TAGS and ALLOWED_ATTR.
    // Both ALLOW_* stay false, because DOMPurify checks them before the allow-list and defaults
    // them to true. SANITIZE_NAMED_PROPS prefixes every id with user-content-, so untrusted text
    // never takes an id the page's scripts look up (marked itself writes none).
    container.innerHTML = DOMPurify.sanitize(
      marked.parse(String(text), { gfm: true, breaks: false }),
      {
        ALLOWED_TAGS: [...MARKDOWN_TAGS],
        ALLOWED_ATTR: [...MARKDOWN_ATTRIBUTES],
        ALLOW_ARIA_ATTR: false,
        ALLOW_DATA_ATTR: false,
        SANITIZE_NAMED_PROPS: true,
      },
    );
    // The fragment ends at MARKDOWN_DEPTH before the browser lays it out: nothing here reads
    // layout.
    endNestingAtDepth(container);
    // After the depth walk, which turns what lies below the limit into text: no bidi control
    // character and no other character DIRECTION_CHARACTERS names is left in a text node or a
    // title.
    showDirectionMarks(container);
    // Untrusted Markdown keeps no class but the one the renderer writes, so it cannot borrow a rule
    // of the stylesheets: hidden, a fixed position, or the look of the application's own controls.
    // The element and its text stay. Only the depth walk and showDirectionMarks run between the
    // write above and this pass; neither adds an element or a class.
    for (const element of container.querySelectorAll('[class]')) {
      if (!rendererClass(element)) element.removeAttribute('class');
    }
    // dir="rtl" draws Latin-only text right to left with no visible sign: measured in Chromium,
    // "1 - 2" as "2 - 1" and "../../etc/passwd" as "etc/passwd/../..". In any letter case it
    // becomes auto, so an element is drawn right to left only when its first strong character is
    // right to left, as an honest right-to-left passage's is. Every other value stays as written:
    // ltr, auto, an empty and an invalid value cannot draw Latin text right to left.
    for (const element of container.querySelectorAll('[dir]')) {
      if (/^rtl$/i.test(element.getAttribute('dir'))) element.setAttribute('dir', 'auto');
    }
    // Evidence links are not arbitrary filesystem/navigation capabilities. The literal prefix
    // keeps HTTPS:// and a leading control character refused; checkedHttpsUrl then refuses a
    // username, a password and what the parser cannot read. The href stays as written.
    for (const anchor of container.querySelectorAll('a')) {
      const href = anchor.getAttribute('href') || '';
      if (href.startsWith('https://') && checkedHttpsUrl(href)) {
        anchor.target = '_blank';
        anchor.rel = 'noopener noreferrer';
      } else if (!(policy.fragmentLinks && href.startsWith('#'))) {
        anchor.removeAttribute('href');
      }
    }
    // A collapsible section is always shown open, so text cannot fold a finding away on screen,
    // in print or in a screenshot; the reader may still fold it with the browser's own marker,
    // which no rule or script of the application touches. The open attribute is not on the list,
    // so whatever the text wrote (open="false", none) is gone before this sets it, and no details
    // keeps a name, which would make opening one close the others.
    for (const details of container.querySelectorAll('details')) {
      details.setAttribute('open', '');
    }
  }
  /** An entry point bound to one policy, which it carries as its frozen policy property. */
  function boundTo(policy) {
    const render = (container, text) => renderMarkdown(policy, container, text);
    Object.defineProperty(render, 'policy', { value: policy, enumerable: true });
    return Object.freeze(render);
  }

  // The two link-target checks, each copied unchanged from the check it replaces (management.js
  // safeLink and operations.js externalUrl), so every caller keeps today's answers.
  function checkedHttpsUrl(url) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return '';
    }
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return '';
    return parsed.href;
  }
  function checkedPlainHttpsUrl(value) {
    try {
      const url = new URL(value);
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash)
        return '';
      return url.href;
    } catch {
      return '';
    }
  }

  window.ThreatlintKernel = Object.freeze({
    el,
    button,
    modelName,
    toast,
    renderReportMarkdown: boundTo(REPORT),
    renderChatMarkdown: boundTo(CHAT),
    checkedHttpsUrl,
    checkedPlainHttpsUrl,
  });
})();
