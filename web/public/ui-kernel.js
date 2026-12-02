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
 *   in a new window without a referrer; every other link loses its href. No element keeps a
 *   class except the language-<word> marked writes on the code of a fenced block, so untrusted
 *   text cannot borrow the stylesheets' classes, and every id and name starts user-content-.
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
  // levels. An element the browser lays out as two boxes (a fieldset) uses that margin up twice
  // as fast, so the rendering proof nests fieldsets to the limit itself.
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
    // A fresh configuration object on every call: nothing DOMPurify keeps can be shared. Media
    // elements and the background attribute are forbidden because they request their URLs at
    // load, with no user action. These hide text, take an element out of its fragment's box or
    // dress it as the application's own control with no class, so they are forbidden too: the
    // hidden, popover and open attributes and their popover targets; color and bgcolor (text in
    // the page's own background colour); dialog and the form controls; rp, canvas, meter,
    // progress and template, whose text the browser never shows; details and summary (the
    // application's own disclosure control); marquee and font; small, sub and sup, and ruby with
    // its annotation rt (half its parent's size), which the browser draws smaller than their
    // parent, so a nested run shrinks a sentence out of sight (the stylesheet floors code, h5 and
    // h6 the same way); big, which the browser draws larger than its parent, so a nested run
    // blows a sentence up to the browser's largest size (60 deep drew text 10,000px high); nobr,
    // whose line never wraps, so a finding card cuts it off; role (an alert, a dialog or a button
    // to assistive technology), inert (hidden from assistive technology and from find in page) and
    // tabindex (a place in the page's focus order ahead of its controls); size, height, width and
    // border, because an hr, a table or a cell made millions of pixels tall or wide pushes
    // everything after it out of reach (width goes with them for hr; on a cell or a column the
    // table's own scroll box holds it). A forbidden element's text stays, except a template's, an
    // audio's and a video's, which DOMPurify drops with them and the browser never showed (a media
    // element's text is fallback content). marked writes none of them, and every other element and
    // attribute the html profile keeps is reviewed in ui-markdown-attributes.test.cjs
    // (KEPT_UNWRITTEN_TAGS, KEPT_ATTRIBUTES).
    // SANITIZE_NAMED_PROPS prefixes every id and name with
    // user-content-, so untrusted text never takes an id the page's scripts look up, nor a name a
    // document, form or window property answers to (marked itself writes neither). An attribute
    // that names an element by its id keeps its value as written, so for and headers are forbidden
    // and aria-* is not allowed (ALLOW_ARIA_ATTR): a label for a page control would act on it when
    // clicked. No data-* is allowed either (ALLOW_DATA_ATTR): the page's scripts select by
    // [data-view], [data-go-view] and [data-tip], so a fragment's span would act as a navigation
    // item or a help anchor. marked writes none of them.
    container.innerHTML = DOMPurify.sanitize(
      marked.parse(String(text), { gfm: true, breaks: false }),
      {
        USE_PROFILES: { html: true },
        FORBID_TAGS: [
          'img',
          'style',
          'form',
          'input',
          'button',
          'iframe',
          'object',
          'audio',
          'video',
          'source',
          'track',
          'dialog',
          'textarea',
          'select',
          'datalist',
          'option',
          'optgroup',
          'details',
          'summary',
          'rp',
          'canvas',
          'meter',
          'progress',
          'template',
          'marquee',
          'font',
          'small',
          'sub',
          'sup',
          'nobr',
          'ruby',
          'rt',
          'big',
        ],
        FORBID_ATTR: [
          'style',
          'srcset',
          'background',
          'hidden',
          'popover',
          'popovertarget',
          'popovertargetaction',
          'open',
          'for',
          'headers',
          'color',
          'bgcolor',
          'role',
          'inert',
          'tabindex',
          'size',
          'height',
          'width',
          'border',
        ],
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
