'use strict';

/**
 * The script tags of web/public/index.html, read as markup by the rendering proof's strict parser
 * (render-proof/markup.cjs), so a comment, a raw-text element or the case and spacing of a tag
 * cannot hide one or add one.
 */

const { publicSource } = require('./dom.cjs');
const { parseMarkup, walk } = require('./render-proof/markup.cjs');

/** Each script of index.html in document order: { src (undefined without one), deferred }. */
function indexScripts() {
  return [...walk(parseMarkup(publicSource('index.html')))]
    .filter(element => element.name === 'script')
    .map(element => {
      const attributes = new Map(element.attributes);
      return { src: attributes.get('src'), deferred: attributes.has('defer') };
    });
}

module.exports = { indexScripts };
