'use strict';

/** The worker thread of pdfLines (pdf-text.cjs): reads one PDF and answers its lines, or why it could not be read. */

const { parentPort, workerData } = require('node:worker_threads');
const { readLines } = require('./pdf-text.cjs');

readLines(workerData.data, workerData.limits).then(
  lines => parentPort.postMessage({ lines }),
  error => parentPort.postMessage({ error: error.message }),
);
