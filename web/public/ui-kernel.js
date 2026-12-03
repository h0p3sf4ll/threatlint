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
 *   keeps a name. Every details is shown open.
 *   No element lies more than MARKDOWN_DEPTH levels below the container: deeper structure becomes
 *   the text of the element at that level. Without marked or DOMPurify, or when either or one of
 *   the kernel's passes throws, the text is shown as text (a throw also writes one fixed
 *   console.warn).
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

  // What untrusted Markdown may keep. DOMPurify removes every element and every attribute not
  // named here (an element's text stays, by its KEEP_CONTENT), so a name a DOMPurify upgrade adds
  // is refused until it is listed. The first group of each list is what marked writes; every
  // other name is reviewed, with why it may stay, in ui-markdown-attributes.test.cjs
  // (KEPT_UNWRITTEN_TAGS, KEPT_ATTRIBUTES). Left off on purpose, though marked writes two of them
  // or DOMPurify's html profile knows them: img, the media elements and the background attribute
  // request their URLs at load, with no user action; input (marked's task-list box), button,
  // dialog and the other form controls dress as the application's own controls; the hidden,
  // popover and open attributes and their popover targets hide text or take an element out of its
  // fragment's box; color and bgcolor paint text in the page's own background colour; rp, canvas,
  // meter, progress and template hold text the browser never shows; marquee and font; small, and
  // ruby with its annotation rt (half its parent's size), which the browser draws smaller than
  // their parent, so a nested run shrinks a sentence out of sight (the stylesheet floors code, h5,
  // h6, sup and sub instead); big, which the browser draws larger than its parent, so a nested run blows a sentence up
  // to the browser's largest size (60 deep drew text 10,000px high); nobr, whose line never wraps,
  // so a finding card cuts it off; role (an alert, a dialog or a button to assistive technology),
  // inert (hidden from assistive technology and from find in page) and tabindex (a place in the
  // page's focus order ahead of its controls); size, height, width and border, because an hr, a
  // table or a cell made millions of pixels tall or wide pushes everything after it out of reach;
  // style and srcset; for and headers, and every aria-* (ALLOW_ARIA_ATTR), which name an element
  // by its id as written, so a label for a page control would act on it when clicked; and every
  // data-* (ALLOW_DATA_ATTR), since the page's scripts select by [data-view], [data-go-view] and
  // [data-tip]; and name, which on details makes an exclusive group, where opening one closes the
  // others of the same name, so text could fold another section away; the landmarks header,
  // footer, main, nav, aside, search and section, which carry the page's own structure to
  // assistive technology (a banner, a navigation or a main region inside a report, as role would)
  // and meet the bare nav and main rules of styles.css (the sidebar's flex column, the page's
  // padding); and the form group fieldset with its legend, label and output, which outside a form
  // has no rendering of its own but a fieldset's frame, and a fieldset lays out as two boxes; and
  // area and map, which work only through an img usemap (img is not kept), so they render
  // nothing of their own and an area's href is a link no reader can reach. A removed element's
  // text
  // stays, except a template's, an audio's and a video's, which DOMPurify drops with them and the
  // browser never showed.
  const MARKDOWN_TAGS = Object.freeze([
    ...['a', 'blockquote', 'br', 'code', 'del', 'em', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6'],
    ...['hr', 'li', 'ol', 'p', 'pre', 'strong', 'table', 'tbody', 'td', 'th', 'thead', 'tr'],
    ...['ul'],
    ...['abbr', 'acronym', 'address', 'article', 'b', 'bdi', 'bdo', 'blink', 'body'],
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
    ...['align', 'alt', 'checked', 'class', 'disabled', 'href', 'src', 'start', 'title'],
    ...['type'],
    ...['accept', 'action', 'autocapitalize', 'autocomplete', 'autopictureinpicture'],
    ...['autoplay', 'capture', 'cellpadding', 'cellspacing', 'cite', 'clear', 'cols'],
    ...['colspan', 'command', 'commandfor', 'controls', 'controlslist', 'coords'],
    ...['crossorigin', 'datetime', 'decoding', 'default', 'dir', 'disablepictureinpicture'],
    ...['disableremoteplayback', 'download', 'draggable', 'enctype', 'enterkeyhint'],
    ...['exportparts', 'face', 'high', 'hreflang', 'id', 'inputmode', 'integrity', 'ismap'],
    ...['kind', 'label', 'lang', 'list', 'loading', 'loop', 'low', 'max', 'maxlength'],
    ...['media', 'method', 'min', 'minlength', 'multiple', 'muted', 'nonce'],
    ...['noshade', 'novalidate', 'nowrap', 'optimum', 'part', 'pattern', 'placeholder'],
    ...['playsinline', 'poster', 'preload', 'pubdate', 'radiogroup', 'readonly', 'rel'],
    ...['required', 'rev', 'reversed', 'rows', 'rowspan', 'spellcheck', 'scope', 'selected'],
    ...['shape', 'sizes', 'slot', 'span', 'srclang', 'step', 'summary', 'translate'],
    ...['usemap', 'valign', 'value', 'wrap', 'xmlns'],
  ]);

  // The one sentence written when Markdown cannot be rendered: never the text, never the error's
  // message, since both can carry what the hostile text put there.
  const UNRENDERED = 'ThreatLint could not render this Markdown, so it is shown as plain text.';

  function renderMarkdown(policy, container, text) {
    if (!window.marked || !window.DOMPurify) {
      container.textContent = text;
      return;
    }
    // marked overflows its stack on Markdown nested thousands of levels deep ("> " written 6000
    // times), and the sanitiser or a pass below may throw too. The text is then shown as text,
    // as without marked, and whatever markup was half written goes with the old children.
    try {
      writeMarkdown(policy, container, text);
    } catch {
      container.textContent = text;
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
    // Untrusted Markdown keeps no class but the one the renderer writes, so it cannot borrow a rule
    // of the stylesheets: hidden, a fixed position, or the look of the application's own controls.
    // The element and its text stay. Only the depth walk runs between the write above and this
    // pass, and it removes elements, never adds one or a class.
    for (const element of container.querySelectorAll('[class]')) {
      if (!rendererClass(element)) element.removeAttribute('class');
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
    toast,
    renderReportMarkdown: boundTo(REPORT),
    renderChatMarkdown: boundTo(CHAT),
    checkedHttpsUrl,
    checkedPlainHttpsUrl,
  });
})();
