'use strict';

/**
 * Pure comparison for the rendering proof: two lists of render reports (run.cjs) in, the
 * differences out. No browser and no file system, so every rule here is unit-tested in
 * render-proof.test.cjs.
 */

const markup = require('./markup.cjs');

const SECTIONS = Object.freeze([
  'assets',
  'requests',
  'socket',
  'dom',
  'text',
  'styles',
  'screenshot',
  'pageErrors',
  'revealed dom',
  'revealed text',
]);

/** '+/x.js' allows head to add /x.js; '-/x.js' allows head to drop it. */
function parseAllowAssets(entries = []) {
  const added = new Set();
  const removed = new Set();
  for (const entry of entries) {
    const match = /^([+-])(\/\S+)$/.exec(entry);
    if (!match)
      throw new TypeError(`--allow-assets entries look like +/new.js or -/old.css: '${entry}'`);
    (match[1] === '+' ? added : removed).add(match[2]);
  }
  return { added, removed };
}

/**
 * '+--x' allows head to add the custom property --x, '---x' (a minus, then the name) allows head
 * to drop it. A custom
 * property inherits, so one token added to :root appears in the computed style of every element;
 * the allowance excuses only its presence on one side. A value that changed where both sides have
 * the property is still a difference, and so is every standard property that uses it.
 */
function parseAllowCustomProperties(entries = []) {
  const added = new Set();
  const removed = new Set();
  for (const entry of entries) {
    const match = /^([+-])(--[A-Za-z0-9_-]+)$/.exec(entry);
    if (!match) {
      throw new TypeError(
        `--allow-custom-properties entries look like +--new-token or ---old-token: '${entry}'`,
      );
    }
    (match[1] === '+' ? added : removed).add(match[2]);
  }
  return { added, removed };
}

function withoutAssets(list, assets) {
  return list.filter(item => !assets.has(item));
}

function withoutRequests(list, assets) {
  return list.filter(item => !assets.has(item.replace(/^GET /, '').replace(/\?.*$/, '')));
}

/**
 * The rendered tree without the script and stylesheet elements of allowed assets, adjacent text
 * merged again (the whitespace around a removed tag folds into one space, as it renders).
 */
function pruneTree(node, assets) {
  if (!Array.isArray(node) || assets.size === 0) return node;
  const [tag, attributes, state, children] = node;
  const kept = [];
  for (const child of children) {
    if (Array.isArray(child)) {
      const [childTag, childAttributes] = child;
      const url = Object.fromEntries(childAttributes)[childTag === 'link' ? 'href' : 'src'];
      if ((childTag === 'script' || childTag === 'link') && assets.has(url)) continue;
      kept.push(pruneTree(child, assets));
    } else if (typeof kept.at(-1) === 'string') {
      kept[kept.length - 1] = `${kept.at(-1)}${child}`.replace(/\s+/g, ' ');
    } else {
      kept.push(child);
    }
  }
  return [tag, attributes, state, kept];
}

// How many differences of one section and render the proof lists; the count covers every one.
const LISTED = 20;

/**
 * Every difference of one section and render, bounded: null when there is none, else { count,
 * first: the first LISTED, more: how many were cut } (more only when some were), so a declared
 * difference never hides an undeclared one behind it.
 */
function bounded(list) {
  if (!list.length) return null;
  const detail = { count: list.length, first: list.slice(0, LISTED) };
  if (list.length > LISTED) detail.more = list.length - LISTED;
  return detail;
}

/** Each item only one list has, paired in order (markup.align): [{ base, head }], null opposite. */
function listDifferences(left, right) {
  return markup
    .align(left, right, item => JSON.stringify(item))
    .filter(([i, j]) => i === null || j === null)
    .map(([i, j]) => ({ base: i === null ? null : left[i], head: j === null ? null : right[j] }));
}

const nodeTag = node => (Array.isArray(node) ? node[0] : '#text');
function nodeId(node) {
  const id = Array.isArray(node) ? node[1].find(([name]) => name === 'id') : undefined;
  return id ? id[1] : '';
}
/** A node as a difference names it: its text, or <tag#id> (never a whole subtree). */
const shown = node =>
  Array.isArray(node) ? `<${node[0]}${nodeId(node) && `#${nodeId(node)}`}>` : node;

/**
 * Every difference between two rendered DOM trees, each { where, base, head }: a changed tag (not
 * looked into further), attributes or state (the children are still compared), changed text, and
 * a child only one side has (base or head null; the children are paired by tag and id, then by
 * tag, so everything after an added or removed child is still compared with its twin).
 */
function treeDifferences(left, right, where = 'html', out = []) {
  if (!Array.isArray(left) || !Array.isArray(right)) {
    if (left !== right) out.push({ where, base: shown(left), head: shown(right) });
    return out;
  }
  const [tag, attributes, state, children] = left;
  const [headTag, headAttributes, headState, headChildren] = right;
  if (tag !== headTag) {
    out.push({ where, base: tag, head: headTag });
    return out;
  }
  if (JSON.stringify(attributes) !== JSON.stringify(headAttributes)) {
    out.push({ where: `${where} attributes`, base: attributes, head: headAttributes });
  }
  if (JSON.stringify(state) !== JSON.stringify(headState)) {
    out.push({ where: `${where} state`, base: state, head: headState });
  }
  const pairs = markup.align(children, headChildren, n => `${nodeTag(n)}#${nodeId(n)}`, nodeTag);
  for (const [i, j] of pairs) {
    if (j === null) {
      const child = children[i];
      out.push({ where: `${where} > ${nodeTag(child)}[${i}]`, base: shown(child), head: null });
    } else if (i === null) {
      const child = headChildren[j];
      out.push({
        where: `${where} > ${nodeTag(child)}[${j} in head]`,
        base: null,
        head: shown(child),
      });
    } else {
      treeDifferences(
        children[i],
        headChildren[j],
        `${where} > ${nodeTag(children[i])}[${i}]`,
        out,
      );
    }
  }
  return out;
}

/**
 * Every differing line of two texts: a changed line { line, base, head }, a line only base has
 * { line, base, head: null } and one only head has { headLine, base: null, head } (lines paired by
 * markup.align, so one added line shifts nothing after it).
 */
function textDifferences(left, right) {
  if (left === right) return [];
  const a = left.split('\n');
  const b = right.split('\n');
  const out = [];
  for (const [i, j] of markup.align(
    a,
    b,
    line => line,
    () => '',
  )) {
    if (i === null) out.push({ headLine: j + 1, base: null, head: b[j] });
    else if (j === null) out.push({ line: i + 1, base: a[i], head: null });
    else if (a[i] !== b[j]) out.push({ line: i + 1, base: a[i], head: b[j] });
  }
  return out;
}

/**
 * A custom property's computed value is its token text as written, so a formatter's spacing
 * (Inter,sans-serif against Inter, sans-serif) shows there and nowhere else; the properties that
 * use it compute the same. Spacing around commas and runs of whitespace are folded for -- names.
 */
function styleValue(name, value) {
  if (typeof value !== 'string' || !name.startsWith('--')) return value;
  return value
    .replace(/\s*,\s*/g, ',')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Per selector, the box and the properties that differ (self, ::before, ::after). allowed
 * (parseAllowCustomProperties) excuses a custom property that only head adds or only base has.
 */
function styleDifferences(left, right, allowed = parseAllowCustomProperties()) {
  const differences = [];
  for (const selector of new Set([...Object.keys(left), ...Object.keys(right)])) {
    const a = left[selector] ?? null;
    const b = right[selector] ?? null;
    if (a === null || b === null) {
      if (a !== b) differences.push({ selector, base: a && 'present', head: b && 'present' });
      continue;
    }
    if (JSON.stringify(a.box) !== JSON.stringify(b.box)) {
      differences.push({ selector, part: 'box', base: a.box, head: b.box });
    }
    for (const part of ['self', 'before', 'after']) {
      for (const name of new Set([...Object.keys(a[part]), ...Object.keys(b[part])])) {
        const inBase = Object.hasOwn(a[part], name);
        const inHead = Object.hasOwn(b[part], name);
        if (!inBase && inHead && allowed.added.has(name)) continue;
        if (inBase && !inHead && allowed.removed.has(name)) continue;
        if (styleValue(name, a[part][name]) !== styleValue(name, b[part][name])) {
          differences.push({
            selector,
            part,
            property: name,
            base: a[part][name],
            head: b[part][name],
          });
        }
      }
    }
  }
  return differences;
}

/**
 * Compares the renders of base and head that share a key. allowAssets ('+/x.js', '-/y.css')
 * excuses scripts and stylesheets a step adds or removes on purpose, in the asset lists, the
 * request log and the rendered tree alike. allowCustomProperties ('+--x', '---y') excuses custom
 * properties a step adds to or drops from the stylesheets on purpose, in the computed styles only.
 * Returns { same, differences: [{ key, section, detail }] }: one entry per section and render,
 * whose detail lists every difference of that section, bounded (bounded()), except the
 * screenshot's, which is the two hashes.
 */
function compareReports(base, head, { allowAssets = [], allowCustomProperties = [] } = {}) {
  const { added, removed } = parseAllowAssets(allowAssets);
  const customProperties = parseAllowCustomProperties(allowCustomProperties);
  const differences = [];
  const baseByKey = new Map(base.map(report => [report.key, report]));
  const headByKey = new Map(head.map(report => [report.key, report]));
  for (const key of new Set([...baseByKey.keys(), ...headByKey.keys()])) {
    const a = baseByKey.get(key);
    const b = headByKey.get(key);
    if (!a || !b) {
      differences.push({ key, section: 'render', detail: `only in ${a ? 'base' : 'head'}` });
      continue;
    }
    const push = (section, detail) => {
      if (detail) differences.push({ key, section, detail });
    };
    for (const kind of ['scripts', 'stylesheets']) {
      push(
        'assets',
        bounded(
          listDifferences(
            withoutAssets(a.assets[kind], removed),
            withoutAssets(b.assets[kind], added),
          ),
        ),
      );
    }
    // As a sorted list: the page starts image loads and fetches from different tasks, so the
    // order in which they are initiated is not fixed (answers are still fulfilled in order).
    push(
      'requests',
      bounded(
        listDifferences(
          withoutRequests(a.requests, removed).sort(),
          withoutRequests(b.requests, added).sort(),
        ),
      ),
    );
    push('socket', bounded(listDifferences(a.socket, b.socket)));
    push('dom', bounded(treeDifferences(pruneTree(a.tree, removed), pruneTree(b.tree, added))));
    push('text', bounded(textDifferences(a.text, b.text)));
    push('styles', bounded(styleDifferences(a.styles, b.styles, customProperties)));
    if (a.screenshot !== b.screenshot)
      push('screenshot', { base: a.screenshot, head: b.screenshot });
    push('pageErrors', bounded(listDifferences(a.pageErrors, b.pageErrors)));
    // The pass with everything hidden laid out (run.cjs): whitespace in content not shown at load.
    if (a.revealed || b.revealed) {
      push(
        'revealed dom',
        bounded(
          treeDifferences(pruneTree(a.revealed?.tree, removed), pruneTree(b.revealed?.tree, added)),
        ),
      );
      push(
        'revealed text',
        bounded(textDifferences(a.revealed?.text ?? '', b.revealed?.text ?? '')),
      );
    }
  }
  return { same: differences.length === 0, differences };
}

const MARKUP_PAGES = Object.freeze(['index.html', 'login.html']);

/**
 * The markup comparison (markup.cjs) of each page whose bytes differ between two revisions' files
 * (Map<path, Buffer>): { 'index.html': { differences, sites } }, sites being the count of accepted
 * whitespace gaps. A page that does not parse is one difference that says why.
 */
function markupComparison(baseFiles, headFiles) {
  const result = {};
  for (const file of MARKUP_PAGES) {
    const before = baseFiles.get(file);
    const after = headFiles.get(file);
    if (!before || !after || before.equals(after)) continue;
    try {
      const compared = markup.compareMarkup(before.toString('utf8'), after.toString('utf8'));
      result[file] = { differences: compared.differences, sites: compared.sites.length };
    } catch (error) {
      result[file] = {
        differences: [{ what: 'parse', path: file, before: null, after: error.message }],
        sites: 0,
      };
    }
  }
  return result;
}

/**
 * Every element that holds whitespace text and had no box even in the revealed pass, over all
 * reports, sorted: whitespace there is proven by the markup comparison alone, so the proof lists it.
 */
function notLaidOut(reports) {
  return [...new Set(reports.flatMap(report => report.notLaidOut || []))].sort();
}

// Console errors another invariant already reports: a resource answered with an error status (the
// request log, unrouted and missing name what was asked) and a CSP refusal (violations).
const REPORTED_ELSEWHERE = [
  /^Failed to load resource\b/,
  /violates the following Content Security Policy directive/,
];

// The browser's refusal of a script or stylesheet answered with the wrong MIME type: for a file
// the revision does not have, the site answers the page, and missing already names that request.
// A refusal is set aside only when the URL it names is one missing lists.
const MIME_REFUSAL =
  /^Refused to (?:execute script|apply style) from '([^']*)' because its MIME type\b/;
function reportedAsMissing(text, missing) {
  const match = MIME_REFUSAL.exec(text);
  if (!match) return false;
  try {
    return missing.includes(`GET ${new URL(match[1]).pathname}`);
  } catch {
    return false;
  }
}

/**
 * What one render must never show, whatever the other revision does: an uncaught error in the
 * page, a script or stylesheet the revision does not have (answered with the page, which the
 * browser refuses), a console error (other than those another invariant reports, the MIME
 * refusal of such a missing script or stylesheet among them), a CSP
 * violation, a request for another origin, untrusted markup that kept a dangerous part, a request
 * for a URL only the fixtures' untrusted markup names (a path under /proof-), a payload that ran,
 * or an animation still running after settling. render:check renders the head against itself, so
 * a failure the same on both sides is caught here or nowhere. Returns [{ key, problem, detail }].
 */
function invariantProblems(reports) {
  const problems = [];
  for (const report of reports) {
    const add = (problem, detail) => problems.push({ key: report.key, problem, detail });
    if (report.pageErrors.length) add('uncaught error in the page', report.pageErrors);
    if (report.missing?.length) {
      add('a script or stylesheet did not load (the page was answered instead)', report.missing);
    }
    const consoleErrors = (report.consoleErrors ?? []).filter(
      text =>
        !REPORTED_ELSEWHERE.some(pattern => pattern.test(text)) &&
        !reportedAsMissing(text, report.missing ?? []),
    );
    if (consoleErrors.length) add('console error', consoleErrors);
    if (report.violations.length) add('Content-Security-Policy violation', report.violations);
    if (report.foreign.length) add('request left the origin', report.foreign);
    if (report.injections.found.length) add('untrusted markup rendered', report.injections.found);
    const fromPayload = report.requests.filter(request => / \/proof-/.test(request));
    if (fromPayload.length) add('untrusted markup requested a URL', fromPayload);
    if (report.injections.ran) add('untrusted script ran', 'window.__proofRan is set');
    if (report.running) add('animation still running after settling', report.running);
  }
  return problems;
}

/**
 * One viewport width inside each band the stylesheets' width media queries make: 375 below the
 * first edge, the middle of each band between two edges, and 80 px past the last edge.
 */
function widthsFromStylesheets(cssTexts) {
  const edges = new Set();
  for (const text of cssTexts) {
    for (const match of text.matchAll(/\((max|min)-width\s*:\s*(\d+)px\)/g)) {
      const value = Number(match[2]);
      // A band starts just above a max-width value and at a min-width value.
      edges.add(match[1] === 'max' ? value + 1 : value);
    }
  }
  const sorted = [...edges].sort((a, b) => a - b);
  if (!sorted.length) return [1280];
  const widths = [Math.min(375, sorted[0] - 1)];
  for (let index = 0; index + 1 < sorted.length; index++) {
    widths.push(Math.floor((sorted[index] + sorted[index + 1] - 1) / 2));
  }
  widths.push(sorted.at(-1) + 80);
  return widths;
}

/**
 * The stylesheets declare only a dark theme (color-scheme: dark), so the proof renders dark only.
 * Returns a problem when a prefers-color-scheme rule appears, so a light theme is never left out
 * of the proof unnoticed.
 */
function colourSchemeProblem(cssTexts) {
  return cssTexts.some(text => /prefers-color-scheme/.test(text))
    ? 'a stylesheet now has a prefers-color-scheme rule: add a light pass to the rendering proof'
    : null;
}

/**
 * Headless Chromium sometimes rasters the same page two ways between page loads, with the DOM,
 * text, every listed computed style and every exact box equal: on this machine 7 pixels of a
 * button border, or the antialiasing of one navigation label (27 to 43 pixels), in roughly one
 * render in eight. A lone screenshot difference is therefore re-rendered (run.cjs) and set aside
 * as raster noise only when both revisions produced one identical screenshot at least once: a
 * real change can never render identically. Anything else stays a difference.
 * hashes: Map of key to { base: Set, head: Set } of every screenshot hash seen.
 * Returns { same, differences, rasterNoise }.
 */
function setAsideRasterNoise(result, hashes) {
  const differences = [];
  const rasterNoise = [];
  for (const difference of result.differences) {
    const seen = hashes.get(difference.key);
    const common = seen ? [...seen.base].filter(hash => seen.head.has(hash)) : [];
    if (loneScreenshot(result, difference) && common.length) {
      rasterNoise.push({ key: difference.key, pixels: difference.detail.pixels, common });
    } else {
      differences.push(difference);
    }
  }
  return { same: differences.length === 0, differences, rasterNoise };
}

/** True when a difference may be raster noise and is worth re-rendering. */
function loneScreenshot(result, difference) {
  return (
    difference.section === 'screenshot' &&
    result.differences.every(other => other.key !== difference.key || other === difference)
  );
}

module.exports = {
  SECTIONS,
  loneScreenshot,
  setAsideRasterNoise,
  parseAllowAssets,
  parseAllowCustomProperties,
  compareReports,
  markupComparison,
  notLaidOut,
  invariantProblems,
  widthsFromStylesheets,
  colourSchemeProblem,
  treeDifferences,
  textDifferences,
  styleDifferences,
  LISTED,
};
