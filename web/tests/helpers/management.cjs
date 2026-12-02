'use strict';

/**
 * The one loader for the Management scripts, so every suite runs them as index.html does: the
 * kernel first, then each /management*.js tag of index.html in document order, all in one vm
 * context. A script on disk that index.html does not load is never run here, so a test cannot
 * pass on a file the page would not have.
 */

const vm = require('node:vm');
const { loadPublicScript, publicSource } = require('./dom.cjs');

const KERNEL = 'ui-kernel.js';

/** The Management scripts index.html loads, in document order, as file names. */
function managementScripts(html = publicSource('index.html')) {
  return [...html.matchAll(/<script\b[^>]*\ssrc="\/(management[^"/]*\.js)"/g)].map(
    match => match[1],
  );
}

/**
 * Runs the kernel and the Management scripts into one page whose globals are `globals` (or an
 * existing vm context) and returns that context.
 */
function loadManagementPage(globals = {}) {
  const context = vm.isContext(globals) ? globals : vm.createContext(globals);
  loadPublicScript(KERNEL, context);
  for (const name of managementScripts()) loadPublicScript(name, context);
  return context;
}

module.exports = { managementScripts, loadManagementPage };
