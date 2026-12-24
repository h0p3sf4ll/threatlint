'use strict';

/**
 * Positioned text lines from an uploaded PDF scan report, using pdf.js (pdfjs-dist, pinned).
 *
 * Each line is { page, y, size, text, parts: [{ x, size, text }] }: `text` serves layout-free parsing (Invicti),
 * while `x`/`y`/`size` let table parsers rebuild columns and rows (MobSF) and tell headings from cells.
 *
 * The PDF is untrusted: pdf.js runs with eval disabled, no font loading, no network/range fetching, and no
 * annotation scripting; only the text layer is read. Text items are regrouped into lines by their baseline so
 * table rows and headings come out in reading order. Page count and output size are capped, but a small file can still
 * hold a page that takes minutes or gigabytes to read. So pdfLines reads in a worker thread (pdf-text-worker.cjs),
 * one file at a time, and stops it at a time or memory limit.
 */

const path = require('node:path');
const { Worker } = require('node:worker_threads');
const { createLimiter } = require('./concurrency.cjs');

const MAX_PAGES = 1000;
const MAX_CHARS = 8 * 1024 * 1024;
const MAX_ITEMS = 2_000_000; // runs of text, with the spaces and line ends between them
const MAX_TIME = 60_000; // milliseconds for one file
const MAX_MEMORY = 512 * 1024 * 1024; // bytes of the worker's heap and buffers together
const MEMORY_CHECK = 50; // milliseconds: a page can inflate by about 500 MB in a second
const LINE_TOLERANCE = 2; // points: items whose baselines differ by less than this share a line
const LATIN_LIGATURE = /^(?:ff[il]?|f[il])$/;
const UNREADABLE = 'The PDF could not be read';
const TOO_MUCH_TEXT = 'The PDF contains more text than can be imported';
const LIGATURE_GAP = 0.12; // em: tolerate kerning noise without swallowing a normal word space

let pdfjs;
/**
 * pdf.js is an ES module; load it once on first use (the legacy build supports Node without a DOM).
 * Its optional canvas package is intentionally not installed (rendering is never used), so the load-time
 * "Cannot load @napi-rs/canvas / Cannot polyfill …" warnings are expected and filtered out here only.
 */
async function loadPdfjs() {
  if (!pdfjs) {
    const warn = console.warn;
    console.warn = (...args) => {
      if (!/^Warning: Cannot (load "@napi-rs\/canvas"|polyfill)/.test(String(args[0])))
        warn(...args);
    };
    try {
      pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs');
    } finally {
      console.warn = warn;
    }
  }
  return pdfjs;
}

/** Coalesce a font's split ligature runs only where the positioned glyphs belong to the same word. */
function lineParts(runs) {
  const parts = [];
  let previous = null;
  for (const run of runs) {
    if (!run.text) {
      previous = null;
      continue;
    }
    const gap = previous ? run.x - (previous.x + previous.width) : Infinity;
    const tolerance = run.size * LIGATURE_GAP;
    const joinsWord =
      previous &&
      !previous.endsInSpace &&
      !run.startsWithSpace &&
      previous.width > 0 &&
      run.width > 0 &&
      Math.abs(gap) <= tolerance &&
      /\p{L}$/u.test(previous.text) &&
      /^\p{L}/u.test(run.text) &&
      (LATIN_LIGATURE.test(previous.text) || LATIN_LIGATURE.test(run.text));
    if (joinsWord) parts[parts.length - 1].text += run.text;
    else parts.push({ x: run.x, size: run.size, text: run.text });
    previous = run;
  }
  return parts;
}

/** Text items of one page joined into lines, top to bottom, left to right. */
function pageLines(items, page = 1) {
  const rows = [];
  // Rows by baseline: those within the tolerance have the same or a neighbouring key.
  const nearby = new Map();
  const rowAt = y => {
    const key = Math.floor(y / LINE_TOLERANCE);
    let first;
    for (const near of [key - 1, key, key + 1])
      for (const row of nearby.get(near) || [])
        if (Math.abs(row.y - y) < LINE_TOLERANCE && !(first?.order < row.order)) first = row;
    if (first) return first;
    const row = { y, order: rows.length, runs: [] };
    rows.push(row);
    if (Number.isFinite(key)) nearby.set(key, [...(nearby.get(key) || []), row]);
    return row;
  };
  for (const item of items) {
    if (typeof item.str !== 'string' || !item.str) continue;
    const [, , , height, x, y] = item.transform;
    const row = rowAt(y);
    row.runs.push({
      x,
      size: Math.abs(height),
      width: item.width,
      startsWithSpace: /^\s/.test(item.str),
      endsInSpace: /\s$/.test(item.str),
      text: item.str
        .replace(/[\uFB00-\uFB06]/g, glyph => glyph.normalize('NFKC'))
        .replace(/\s+/g, ' ')
        .trim(),
    });
  }
  return rows
    .sort((a, b) => b.y - a.y) // PDF y grows upward
    .flatMap(({ y, runs }) => {
      const parts = lineParts(runs.sort((a, b) => a.x - b.x));
      return parts.length
        ? [
            {
              page,
              y,
              parts,
              size: parts.reduce((size, part) => Math.max(size, part.size), 0),
              text: parts.map(part => part.text).join(' '),
            },
          ]
        : [];
    });
}

/** Positioned lines from every page, in reading order. Runs in the worker thread. */
async function readLines(data, { maxPages = MAX_PAGES, maxItems = MAX_ITEMS } = {}) {
  const { getDocument } = await loadPdfjs();
  const task = getDocument({
    data,
    isEvalSupported: false,
    disableFontFace: true,
    useSystemFonts: false,
    disableRange: true,
    disableStream: true,
    disableAutoFetch: true,
    enableXfa: false,
    verbosity: 0,
  });
  let document;
  try {
    document = await task.promise;
  } catch (error) {
    throw new Error(
      error?.name === 'PasswordException'
        ? 'The PDF is password-protected; export it without a password'
        : UNREADABLE,
    );
  }
  try {
    if (document.numPages > maxPages)
      throw new Error(
        `The PDF has ${document.numPages} pages; at most ${maxPages} can be imported`,
      );
    const lines = [];
    let chars = 0,
      runs = 0;
    for (let number = 1; number <= document.numPages; number += 1) {
      const page = await document.getPage(number);
      const { items } = await page.getTextContent();
      page.cleanup();
      runs += items.length;
      if (runs > maxItems) throw new Error(TOO_MUCH_TEXT);
      for (const line of pageLines(items, number)) {
        chars += line.text.length + 1;
        if (chars > MAX_CHARS) throw new Error(TOO_MUCH_TEXT);
        lines.push(line);
      }
    }
    return lines;
  } finally {
    await task.destroy();
  }
}

/** readLines(data, limits) in a worker thread, which ends with its answer or at a limit. */
function readInWorker(data, { maxTime = MAX_TIME, maxMemory = MAX_MEMORY, ...limits }) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(path.join(__dirname, 'pdf-text-worker.cjs'), {
      workerData: { data, limits },
      transferList: [data.buffer],
      // Twice maxMemory, so that the check below ends the worker first: V8 ends the whole process, not only the
      // worker, when one large allocation does not fit under this limit.
      resourceLimits: { maxOldGenerationSizeMb: (2 * maxMemory) / 1024 / 1024 },
    });
    const end = (settle, answer) => {
      clearTimeout(deadline);
      clearInterval(watch);
      settle(answer);
      worker.terminate();
    };
    const refuse = message => end(reject, new Error(message));
    const tooLarge = () => refuse('The PDF needs too much memory to read');
    const deadline = setTimeout(() => refuse('The PDF takes too long to read'), maxTime);
    // The heap limit does not count buffers, such as an inflated page.
    const watch = setInterval(
      () =>
        worker.getHeapStatistics().then(
          ({ used_heap_size: heap, external_memory: buffers }) => {
            if (heap + buffers > maxMemory) tooLarge();
          },
          () => {}, // it has just ended
        ),
      MEMORY_CHECK,
    );
    worker.once('message', ({ lines, error }) => (lines ? end(resolve, lines) : refuse(error)));
    worker.once('error', error =>
      error?.code === 'ERR_WORKER_OUT_OF_MEMORY' ? tooLarge() : refuse(UNREADABLE),
    );
    worker.once('exit', () => refuse(UNREADABLE));
  });
}

const admitPdf = createLimiter(1, 128, {
  fullMessage: 'Too many PDFs are waiting to be read; try again when they are finished',
});
/** Positioned lines from every page of a PDF, in reading order. */
const pdfLines = (buffer, limits = {}) =>
  admitPdf(() => readInWorker(new Uint8Array(buffer), limits));

module.exports = { pdfLines, pageLines, readLines };
