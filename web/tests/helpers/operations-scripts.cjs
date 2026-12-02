'use strict';

/**
 * The scripts of the Sources and Runtime pages, in the order index.html loads them: the shared
 * Operations helpers, the two pages' modules and operations.js, their composition root.
 * ui-operations-modules.test.cjs holds this list to index.html.
 */

const { loadWithKernel } = require('./dom.cjs');

const OPERATIONS_SCRIPTS = Object.freeze([
  'operations-shared.js',
  'sources-page.js',
  'runtime-request.js',
  'runtime-scan.js',
  'operations.js',
]);

/**
 * Runs the Operations scripts, in order, into a page that already holds what they read at load
 * (poller-pager.js; the kernel is loaded first if the page lacks it). `skip` leaves out the named
 * files, as a page whose request for one of them failed. Returns the context.
 */
function loadOperations(context, { skip = [] } = {}) {
  for (const name of OPERATIONS_SCRIPTS) {
    if (!skip.includes(name)) loadWithKernel(name, context);
  }
  return context;
}

module.exports = { OPERATIONS_SCRIPTS, loadOperations };
