'use strict';

/**
 * Static reader for the Workbench front end's threatlint:* document events, and the check that
 * holds web/tests/ui-events.json to the code. Pure functions over source text: the caller reads
 * the files. Scripts are parsed with acorn as classic scripts, the way index.html loads them.
 *
 * A site is a literal name in one of three positions: document.dispatchEvent(new
 * CustomEvent(name, init)), document.addEventListener(name, ...), or a call to a relay the
 * catalogue declares for that file (relay(name, detail)), whose own new CustomEvent(name, init)
 * must go to document.dispatchEvent and whose init gives every call its bubbles flag, read as at
 * a direct site. Any other threatlint: literal (compared, or after a +), a name
 * built at run time, or a site on another receiver is a problem. Only names, files, top-level
 * detail keys and the bubbles flag are read; what listeners do with the detail is not.
 */

const acorn = require('acorn');

const CATALOGUE = 'web/tests/ui-events.json';
const PREFIX = 'threatlint:';
const EVENT_NAME = /^threatlint:[a-z][a-z0-9-]*$/;
const CHECK_KINDS = ['input-validation', 'ui-hint'];

function parse(source) {
  return acorn.parse(source, {
    ecmaVersion: 'latest',
    sourceType: 'script',
    allowHashBang: true,
    locations: true,
  });
}

/** Calls visit(node, ancestors) for every node, ancestors nearest last. */
function walk(root, visit) {
  const ancestors = [];
  const step = node => {
    visit(node, ancestors);
    ancestors.push(node);
    for (const key of Object.keys(node)) {
      if (key === 'loc') continue;
      const value = node[key];
      for (const child of Array.isArray(value) ? value : [value]) {
        if (child && typeof child.type === 'string') step(child);
      }
    }
    ancestors.pop();
  };
  step(root);
}

/** The text of a string literal or of a template with no expressions, else null. */
function staticText(node) {
  if (node?.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node?.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis[0].value.cooked;
  }
  return null;
}

const isDocument = node => node?.type === 'Identifier' && node.name === 'document';
const propertyName = node =>
  node.computed ? staticText(node.property) : node.property?.name || null;
const isMethod = (node, name) =>
  node?.type === 'CallExpression' &&
  node.callee.type === 'MemberExpression' &&
  propertyName(node.callee) === name;
const keyName = property =>
  property.computed ? staticText(property.key) : (property.key.name ?? String(property.key.value));

/** The detail of a dispatch: none, an object literal's top-level keys, or opaque. */
function describeDetail(node) {
  if (!node) return { kind: 'none', keys: [], spread: false };
  if (
    node.type === 'CallExpression' &&
    node.callee.type === 'MemberExpression' &&
    node.callee.object.name === 'Object' &&
    propertyName(node.callee) === 'freeze'
  ) {
    return describeDetail(node.arguments[0]);
  }
  if (node.type !== 'ObjectExpression') return { kind: 'opaque', keys: [], spread: false };
  const keys = new Set();
  let spread = false;
  for (const property of node.properties) {
    const name = property.type === 'Property' ? keyName(property) : null;
    if (name === null) spread = true;
    else keys.add(name);
  }
  return { kind: 'object', keys: [...keys].sort(), spread };
}

/** Reads the init object of new CustomEvent(name, init): its detail and its bubbles flag. */
function readInit(init) {
  if (!init) return { detail: describeDetail(null), bubbles: false };
  if (init.type !== 'ObjectExpression') return { problem: 'its init is not an object literal' };
  const find = name =>
    init.properties.find(item => item.type === 'Property' && keyName(item) === name);
  const bubbles = find('bubbles');
  if (bubbles && typeof bubbles.value.value !== 'boolean') {
    return { problem: 'its bubbles flag is not a literal' };
  }
  return { detail: describeDetail(find('detail')?.value), bubbles: bubbles?.value.value === true };
}

/** The name a function node is bound to: a declaration or a const/let/var initializer. */
function boundName(node, parent) {
  if (node.type === 'FunctionDeclaration') return node.id?.name || null;
  if (parent?.type === 'VariableDeclarator' && parent.init === node) return parent.id.name;
  return null;
}

const isFunction = node =>
  ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression'].includes(node?.type);

/**
 * Scans one front-end script. options.relays names the functions in this file that dispatch
 * their first argument as the event name with their second as the detail.
 * Returns { sites, problems }.
 */
function scanScript(source, file, { relays = [] } = {}) {
  const sites = [];
  const problems = [];
  let tree;
  try {
    tree = parse(source);
  } catch (error) {
    return { sites, problems: [`${file}: could not be parsed (${error.message})`] };
  }
  const defined = new Set();
  // The bubbles flag of each relay whose CustomEvent goes to document.dispatchEvent.
  const relayBubbles = new Map();
  // The relays a problem already names, so none is also reported as never dispatching.
  const relaysWithProblems = new Set();
  const relaySites = [];
  const at = node => `${file}:${node.loc.start.line}`;
  walk(tree, (node, ancestors) => {
    const parent = ancestors.at(-1);
    if (isFunction(node)) {
      const name = boundName(node, parent);
      if (relays.includes(name)) defined.add(name);
      return;
    }
    const enclosingRelay = () => {
      for (let index = ancestors.length - 1; index >= 0; index--) {
        const name = isFunction(ancestors[index])
          ? boundName(ancestors[index], ancestors[index - 1])
          : null;
        if (relays.includes(name)) return name;
      }
      return null;
    };
    if (node.type === 'NewExpression' && node.callee.name === 'CustomEvent') {
      if (staticText(node.arguments[0]) !== null) return;
      const relay = enclosingRelay();
      if (!relay) {
        problems.push(`${at(node)} builds a CustomEvent with a dynamic event name`);
        return;
      }
      const onDocument =
        isMethod(parent, 'dispatchEvent') &&
        parent.arguments[0] === node &&
        isDocument(parent.callee.object);
      const init = readInit(node.arguments[1]);
      if (!onDocument) {
        problems.push(`${at(node)} relay "${relay}" dispatches not on document`);
        relaysWithProblems.add(relay);
      } else if (init.problem) {
        problems.push(`${at(node)} relay "${relay}" dispatches, but ${init.problem}`);
        relaysWithProblems.add(relay);
      } else {
        relayBubbles.set(relay, init.bubbles);
      }
      return;
    }
    if (node.type === 'TemplateLiteral' && node.expressions.length > 0) {
      if (node.quasis[0].value.cooked.startsWith(PREFIX)) {
        problems.push(`${at(node)} builds a dynamic event name from a template`);
      }
      return;
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      if (staticText(node.left)?.startsWith(PREFIX)) {
        problems.push(`${at(node)} builds a dynamic event name by concatenation`);
      }
      return;
    }
    const name = staticText(node);
    if (name === null || !name.startsWith(PREFIX)) return;
    // The left operand of a + ('threatlint:' + x, 'threatlint:x-' + y): the concatenation problem
    // above already names this line.
    if (parent?.type === 'BinaryExpression' && parent.operator === '+' && parent.left === node) {
      return;
    }
    const grand = ancestors.at(-2);
    const first = list => list?.[0] === node;
    const site = (role, extra) =>
      sites.push({ name, file, line: node.loc.start.line, role, ...extra });
    if (
      parent?.type === 'NewExpression' &&
      parent.callee.name === 'CustomEvent' &&
      first(parent.arguments)
    ) {
      const onDocument =
        isMethod(grand, 'dispatchEvent') &&
        grand.arguments[0] === parent &&
        isDocument(grand.callee.object);
      if (!onDocument) {
        problems.push(`${at(node)} dispatches ${name} not on document`);
        return;
      }
      const init = readInit(parent.arguments[1]);
      if (init.problem) problems.push(`${at(node)} dispatches ${name}, but ${init.problem}`);
      else site('dispatch', { detail: init.detail, bubbles: init.bubbles });
      return;
    }
    if (isMethod(parent, 'addEventListener') && first(parent.arguments)) {
      if (isDocument(parent.callee.object)) site('listen', {});
      else problems.push(`${at(node)} listens for ${name} not on document`);
      return;
    }
    if (
      parent?.type === 'CallExpression' &&
      parent.callee.type === 'Identifier' &&
      relays.includes(parent.callee.name) &&
      first(parent.arguments)
    ) {
      relaySites.push({ relay: parent.callee.name, at: sites.length });
      site('dispatch', { detail: describeDetail(parent.arguments[1]), bubbles: false });
      return;
    }
    problems.push(
      `${at(node)} uses ${name} in a position that is neither a dispatch nor a listen on ` +
        `document: dispatch it with document.dispatchEvent(new CustomEvent(...)), or declare ` +
        `the helper under "relays" in ${CATALOGUE}`,
    );
  });
  for (const relay of relays) {
    if (!defined.has(relay)) {
      problems.push(`${file}: relay "${relay}" is declared in ${CATALOGUE} but not defined`);
    } else if (!relayBubbles.has(relay) && !relaysWithProblems.has(relay)) {
      problems.push(`${file}: relay "${relay}" never dispatches a CustomEvent on document`);
    }
  }
  // A relay's sites take its init's bubbles flag, read as at a direct site.
  for (const { relay, at: index } of relaySites) {
    sites[index].bubbles = relayBubbles.get(relay) ?? false;
  }
  return { sites, problems };
}

/** Desktop IPC channel names: every string literal that is a whole threatlint:name. */
function scanIpc(source, file) {
  const channels = [];
  walk(parse(source), node => {
    const name = staticText(node);
    if (name !== null && EVENT_NAME.test(name)) {
      channels.push({ name, file, line: node.loc.start.line });
    }
  });
  return channels;
}

/** The string elements of an array literal, or null when any element is not a literal string. */
function literalStrings(node) {
  if (node?.type !== 'ArrayExpression') return null;
  const texts = node.elements.map(staticText);
  return texts.includes(null) ? null : texts;
}

/** Resolves the array a for-of loop variable walks: an array literal or a const bound to one. */
function loopValues(identifier, ancestors) {
  const loop = ancestors.findLast(
    item =>
      item.type === 'ForOfStatement' &&
      item.left.type === 'VariableDeclaration' &&
      item.left.declarations[0].id.name === identifier,
  );
  if (!loop) return null;
  if (loop.right.type !== 'Identifier') return literalStrings(loop.right);
  for (const scope of ancestors.slice(0, ancestors.indexOf(loop)).reverse()) {
    for (const statement of Array.isArray(scope.body) ? scope.body : []) {
      if (statement.type !== 'VariableDeclaration') continue;
      const found = statement.declarations.find(item => item.id.name === loop.right.name);
      if (found) return literalStrings(found.init);
    }
  }
  return null;
}

/**
 * Event names a test or script uses: every string literal that is a whole threatlint:name,
 * and every `threatlint:${name}` whose name walks a literal array of short names. Longer
 * prefixes (threatlint:chain:, threatlint://) are not event names and are skipped.
 * Returns { names: [{ name, line }], problems }.
 */
function scanTestNames(source, file) {
  const names = [];
  const problems = [];
  let tree;
  try {
    tree = parse(source);
  } catch (error) {
    return { names, problems: [`${file}: could not be parsed (${error.message})`] };
  }
  walk(tree, (node, ancestors) => {
    const line = node.loc.start.line;
    const text = staticText(node);
    if (text !== null) {
      if (EVENT_NAME.test(text)) names.push({ name: text, line });
      return;
    }
    if (node.type !== 'TemplateLiteral' || node.quasis[0].value.cooked !== PREFIX) return;
    const [expression] = node.expressions;
    const values =
      node.quasis.length === 2 &&
      node.quasis[1].value.cooked === '' &&
      expression.type === 'Identifier'
        ? loopValues(expression.name, ancestors)
        : null;
    if (!values) {
      problems.push(
        `${file}:${line} builds a threatlint: name the check cannot resolve: loop over a const ` +
          'array of literal short names, or write the full name',
      );
      return;
    }
    for (const value of values) names.push({ name: `${PREFIX}${value}`, line });
  });
  return { names, problems };
}

const json = list => JSON.stringify(list);
const sorted = list => [...list].sort();
const unique = list => sorted(new Set(list));
const where = sites => sites.map(site => `${site.file}:${site.line}`).join(', ');

function checkFiles(name, entry, field, verb, sites, problems) {
  const declared = Array.isArray(entry[field]) ? entry[field] : [];
  if (json(declared) !== json(sorted(declared))) {
    problems.push(`${name}: "${field}" must be sorted in ${CATALOGUE}`);
  }
  const found = unique(sites.map(site => site.file));
  if (json(unique(declared)) !== json(found)) {
    problems.push(
      `${name}: "${field}" is ${json(declared)} in ${CATALOGUE}, but the code ${verb} ` +
        `${json(found)}${sites.length ? ` (${where(sites)})` : ''}: set "${field}" to ${json(found)}`,
    );
  }
}

function checkDetail(name, entry, dispatches, problems) {
  const detail = entry.detail;
  const edit = `edit the "detail" of ${name} in ${CATALOGUE} or the dispatch`;
  if (detail === null) {
    for (const site of dispatches) {
      if (site.detail.kind !== 'none') {
        problems.push(
          `${site.file}:${site.line} sends a detail with ${name}, whose entry has none: ${edit}`,
        );
      }
    }
    return;
  }
  if (detail && typeof detail === 'object' && '$passThrough' in detail) {
    for (const site of dispatches) {
      if (site.detail.kind === 'object') {
        problems.push(
          `${site.file}:${site.line} sends an object literal with ${name}, whose entry is ` +
            `$passThrough: list its keys instead, or ${edit}`,
        );
      } else if (site.detail.kind === 'none') {
        problems.push(`${site.file}:${site.line} sends no detail with ${name}: ${edit}`);
      }
    }
    return;
  }
  const declared = Object.keys(detail || {});
  const sent = new Set();
  let spread = false;
  for (const site of dispatches) {
    if (site.detail.kind !== 'object') {
      problems.push(
        `${site.file}:${site.line} sends ${site.detail.kind === 'none' ? 'no detail' : 'an opaque detail'} ` +
          `with ${name}, whose entry lists keys: ${edit}`,
      );
      continue;
    }
    spread ||= site.detail.spread;
    for (const key of site.detail.keys) {
      sent.add(key);
      if (!declared.includes(key)) {
        problems.push(
          `${site.file}:${site.line} sends key "${key}" in ${name}, which is not declared: ${edit}`,
        );
      }
    }
  }
  if (!spread) {
    for (const key of declared) {
      if (!sent.has(key)) {
        problems.push(
          `${name} declares detail key "${key}", which no dispatch site sends: ${edit}`,
        );
      }
    }
  }
}

function checkPins(name, entry, tests, problems) {
  for (const file of entry.pinnedBy || []) {
    if (!Object.hasOwn(tests.names, file)) {
      problems.push(`${name}: pinnedBy names ${file}, which does not exist in web/tests`);
    } else if (!tests.names[file].includes(name)) {
      problems.push(`${name}: pinnedBy names ${file}, but ${file} never names ${name}`);
    }
  }
  for (const item of entry.listenerChecks || []) {
    if (!CHECK_KINDS.includes(item.kind)) {
      problems.push(
        `${name}: check "${item.check}" has kind "${item.kind}"; use ${CHECK_KINDS.join(' or ')}`,
      );
    } else if (item.kind === 'ui-hint' && !item.server) {
      problems.push(
        `${name}: ui-hint check "${item.check}" must name the server route that enforces it`,
      );
    } else if (item.kind === 'input-validation') {
      const pin = item.pinnedBy || {};
      const text = tests.text[pin.file];
      if (typeof text !== 'string' || !pin.scenario || !text.includes(pin.scenario)) {
        problems.push(
          `${name}: input-validation check "${item.check}" names scenario "${pin.scenario}" in ` +
            `${pin.file}, which was not found: point pinnedBy at a scenario that pins it`,
        );
      }
    }
  }
}

function checkIpc(catalogue, ipc, problems) {
  const channels = catalogue.ipcChannels || {};
  const used = new Map();
  for (const item of ipc) if (!used.has(item.name)) used.set(item.name, item);
  for (const [name, item] of used) {
    if (!Object.hasOwn(channels, name)) {
      problems.push(
        `${item.file}:${item.line} uses IPC channel ${name}: add it to "ipcChannels" in ${CATALOGUE}`,
      );
    }
  }
  for (const name of Object.keys(channels)) {
    if (!used.has(name)) {
      problems.push(
        `"ipcChannels" lists ${name}, which no desktop file uses: remove it from ${CATALOGUE}`,
      );
    }
    const entry = catalogue.events?.[name];
    if (entry && !entry.ipc) {
      problems.push(
        `${name} is also a desktop IPC channel: give its entry an "ipc" note in ${CATALOGUE} ` +
          'saying that the two only share a name',
      );
    }
  }
}

/**
 * Holds the catalogue to the code. found: { scans: scanScript results, ipc: scanIpc results,
 * tests: { names: { file: [event names] }, text: { file: source } } }. Returns problem lines,
 * each naming the file:line or entry and what to edit.
 */
function checkCatalogue(catalogue, { scans, ipc = [], tests = { names: {}, text: {} } }) {
  const problems = scans.flatMap(scan => scan.problems);
  const events = catalogue.events || {};
  const names = Object.keys(events);
  if (json(names) !== json(sorted(names))) {
    problems.push(`"events" must be in alphabetical order in ${CATALOGUE}`);
  }
  const byName = new Map();
  for (const site of scans.flatMap(scan => scan.sites)) {
    if (!byName.has(site.name)) byName.set(site.name, []);
    byName.get(site.name).push(site);
  }
  for (const [name, sites] of byName) {
    if (Object.hasOwn(events, name)) continue;
    for (const site of sites) {
      problems.push(
        `${site.file}:${site.line} ${site.role === 'dispatch' ? 'dispatches' : 'listens for'} ` +
          `${name}, which is not catalogued: add an entry for it under "events" in ${CATALOGUE}`,
      );
    }
  }
  for (const name of names) {
    const entry = events[name];
    const sites = byName.get(name) || [];
    const dispatches = sites.filter(site => site.role === 'dispatch');
    const listens = sites.filter(site => site.role === 'listen');
    if (!dispatches.length)
      problems.push(`${name} is never dispatched: remove its entry or the event`);
    if (!listens.length && !entry.awaitsListener)
      problems.push(`${name} is never heard: remove its entry or the event`);
    if (listens.length && entry.awaitsListener)
      problems.push(`${name} is heard now: remove "awaitsListener" from its entry`);
    checkFiles(name, entry, 'dispatchers', 'dispatches it from', dispatches, problems);
    checkFiles(name, entry, 'listeners', 'listens for it in', listens, problems);
    checkDetail(name, entry, dispatches, problems);
    for (const site of dispatches) {
      if (site.bubbles !== (entry.bubbles === true)) {
        problems.push(
          `${site.file}:${site.line} dispatches ${name} with bubbles ${site.bubbles}: set ` +
            `"bubbles" to ${site.bubbles} in ${CATALOGUE} or change the dispatch`,
        );
      }
    }
    checkPins(name, entry, tests, problems);
  }
  checkIpc(catalogue, ipc, problems);
  return problems;
}

/**
 * Holds the names that tests and scripts write to the catalogue, so a misspelled event that
 * nothing hears cannot make an assertion pass. reads: [{ file, names, problems, desktop }],
 * where names come from scanTestNames and desktop marks a test of the desktop IPC code, whose
 * names must be IPC channels instead of events.
 */
function checkTestNames(catalogue, reads) {
  const problems = [];
  const events = catalogue.events || {};
  const channels = catalogue.ipcChannels || {};
  for (const read of reads) {
    problems.push(...read.problems);
    for (const { name, line } of read.names) {
      if (read.desktop ? Object.hasOwn(channels, name) : Object.hasOwn(events, name)) continue;
      problems.push(
        `${read.file}:${line} names ${name}, which is not ${read.desktop ? 'a desktop IPC channel' : 'a catalogued event'}: ` +
          `fix the name, or add it under "${read.desktop ? 'ipcChannels' : 'events'}" in ${CATALOGUE}`,
      );
    }
  }
  return problems;
}

module.exports = {
  CATALOGUE,
  checkCatalogue,
  checkTestNames,
  scanIpc,
  scanScript,
  scanTestNames,
};
