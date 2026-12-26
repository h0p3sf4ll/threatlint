'use strict';

/**
 * The one way the fake-DOM suites load the Workbench shell (web/public/app.js), on top of
 * loadWithKernel and in the order web/public/index.html lists the scripts:
 *
 *   1. the scripts listed before /app.js that the test asks for in `helpers` (for example
 *      activity-log.js), with ui-kernel.js first as loadWithKernel does;
 *   2. onShell(context), where a test takes its snapshots of the context and the window;
 *   3. /model-settings.js and every /workbench-*.js listed before /app.js (app.js creates its modules from them, so they
 *      always load) except those named in `without`, which stand for a file that did not load
 *      (missing or blocked): its namespace is then missing, as in the page;
 *   4. app.js. With exports: true, `module` is defined only while app.js runs, so app.js hands
 *      back { createWorkbench, boot } instead of booting itself.
 *
 * Helpers a test stands in for (ThreatlintProfile, ThreatlintPlatformControls, ...) are simply
 * not named. Returns { context, workbench } (workbench: app.js's exports, or undefined).
 */

const vm = require('node:vm');
const { loadWithKernel, publicSource } = require('./dom.cjs');

/** The local scripts index.html lists before /app.js, in order, as file names. */
function scriptsBeforeApp() {
  const names = [...publicSource('index.html').matchAll(/<script src="\/([^"]+)" defer>/g)].map(
    match => match[1],
  );
  const app = names.indexOf('app.js');
  if (app === -1) throw new Error('index.html lists no /app.js');
  return names.slice(0, app);
}

const isWorkbenchModule = name => /^(?:model-settings|workbench-[a-z-]+)\.js$/.test(name);

/** The window namespaces the shell modules add, and the only names the shell scripts may add. */
const WORKBENCH_NAMESPACES = Object.freeze([
  'ThreatlintModelSettings',
  'ThreatlintWorkbenchCustomWorkflows',
  'ThreatlintWorkbenchFalsePositives',
  'ThreatlintWorkbenchIntegrationSettings',
  'ThreatlintWorkbenchReports',
  'ThreatlintWorkbenchReviewSets',
]);

function loadShell(globals, { helpers = [], exports = false, onShell, without = [] } = {}) {
  const before = scriptsBeforeApp();
  for (const name of helpers) {
    if (!before.includes(name) || isWorkbenchModule(name)) {
      throw new Error(`${name} is not a helper index.html lists before /app.js`);
    }
  }
  for (const name of without) {
    if (!before.includes(name) || !isWorkbenchModule(name)) {
      throw new Error(`${name} is not a shell module index.html lists before /app.js`);
    }
  }
  let context = vm.isContext(globals) ? globals : vm.createContext(globals);
  for (const name of before.filter(item => helpers.includes(item))) {
    context = loadWithKernel(name, context);
  }
  onShell?.(context);
  for (const name of before.filter(isWorkbenchModule)) {
    if (!without.includes(name)) context = loadWithKernel(name, context);
  }
  if (!exports) return { context: loadWithKernel('app.js', context), workbench: undefined };
  const module = { exports: {} };
  context.module = module;
  try {
    loadWithKernel('app.js', context);
  } finally {
    delete context.module;
  }
  return { context, workbench: module.exports };
}

module.exports = { WORKBENCH_NAMESPACES, loadShell, scriptsBeforeApp };
