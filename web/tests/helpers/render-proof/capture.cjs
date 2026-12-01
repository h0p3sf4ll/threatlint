'use strict';

/* global document, window, getComputedStyle, Node */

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

/** Scripts and stylesheets in document order: what the page loaded and from where. */
function assets() {
  return {
    scripts: [...document.scripts].map(script => script.getAttribute('src') || '(inline)'),
    stylesheets: [...document.styleSheets].map(sheet => sheet.href || '(inline)'),
  };
}

/**
 * The DOM after load: each element as [tag, sorted attributes, control state, children], text
 * nodes as their text with whitespace runs folded (whitespace-only nodes kept as ' ', because a
 * space between inline elements renders). Comments are left out.
 */
function rendered() {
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
    if (node.nodeType === Node.TEXT_NODE) return node.data.replace(/\s+/g, ' ');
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
  return { tree: walk(document.documentElement), text: document.body.innerText };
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
 * neutralize; data-* and id attributes survive DOMPurify, so the check looks only at what a sanitizer
 * must remove: script, iframe, object and embed elements tagged proof-*, any on* attribute, and any
 * URL attribute that starts with javascript:. textMarkers lists literal payload texts that a
 * text-only field must show as text.
 */
function injections(textMarkers) {
  const found = [];
  for (const element of document.querySelectorAll('script, iframe, object, embed, frame')) {
    if ((element.id || '').startsWith('proof-'))
      found.push(`<${element.localName} id=${element.id}>`);
  }
  for (const element of document.querySelectorAll('*')) {
    for (const attribute of element.attributes) {
      const name = attribute.name.toLowerCase();
      if (name.startsWith('on')) found.push(`<${element.localName} ${name}>`);
      if (
        ['href', 'src', 'action', 'formaction', 'xlink:href', 'poster', 'data'].includes(name) &&
        /^\s*javascript:/i.test(attribute.value)
      ) {
        found.push(`<${element.localName} ${name}=javascript:>`);
      }
    }
  }
  const text = document.body.textContent;
  const shownAsText = textMarkers.filter(marker => text.includes(marker));
  return { found, shownAsText };
}

module.exports = { settle, assets, rendered, styles, injections };
