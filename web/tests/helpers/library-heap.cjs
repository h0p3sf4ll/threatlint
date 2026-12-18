'use strict';

/**
 * Heap measurement for the report library's memory scenarios: how much of the heap a value keeps
 * alive after full garbage collections. V8 offers gc() only behind --expose-gc, which this helper
 * sets for its own test process when it is loaded.
 */
const v8 = require('node:v8');
const vm = require('node:vm');

v8.setFlagsFromString('--expose-gc');
const gc = vm.runInNewContext('gc');

function heapUsed() {
  gc();
  gc();
  return process.memoryUsage().heapUsed;
}

/** Large text as a worker's answer brings it: a string JSON.parse made, not a rope of repeats. */
function parsedText(length, fill = 'x', suffix = '') {
  return JSON.parse(JSON.stringify(`${fill.repeat(length)}${suffix}`));
}

let held = null;

/**
 * Runs work and returns { kept, retained }: what it resolved to, and the bytes of heap that value
 * (and whatever it keeps) still holds after collection.
 */
async function heapKeptBy(work) {
  const before = heapUsed();
  held = await work();
  const retained = heapUsed() - before;
  const kept = held;
  held = null;
  return { kept, retained };
}

const MiB = 1024 * 1024;

module.exports = { heapKeptBy, heapUsed, parsedText, MiB };
