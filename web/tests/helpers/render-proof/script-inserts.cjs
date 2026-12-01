'use strict';

/**
 * Which static elements of a page do its scripts insert content into, and could whitespace that a
 * reformat put at an edge of one of them render next to what a script inserts there?
 *
 * The markup comparison (markup.cjs) accepts whitespace at the edge of a block container, because
 * with the page as written a line box starts or ends there. A script that later appends inline
 * content after trailing whitespace, or prepends it before leading whitespace, puts that whitespace
 * between two pieces of inline content, where it renders. The rendering proof runs the scripts, so
 * it sees that for what happens at load; for content inserted only after a click it does not.
 * This module finds, without a browser, every insertion a page's scripts make into a static
 * element, so render-proof-script-inserts.test.cjs can list the containers at risk and say why each
 * is safe.
 *
 * insertions() parses each script with acorn and resolves the receiver of every append, prepend,
 * appendChild, insertBefore, insertAdjacent*, before, after and replaceWith call to the static
 * elements it can name: $('id') and document.getElementById() with a literal, a template literal
 * (matched as a pattern) or a for-of variable over an array of literals; document.querySelector(),
 * querySelectorAll() and closest() with a selector of tags, ids, classes and attributes (a template
 * part matches anything, a pseudo-class is ignored, so the match is a superset); document.body and
 * document.head. It follows a lookup through const and let bindings in the enclosing function,
 * for-of and forEach loops, parentNode and parentElement, and child and sibling properties (taken
 * as every child or sibling). A lookup that leaves that reach (passed to a call, stored in an array
 * or object, returned) counts as an insertion at both edges ("escapes"). A lookup it cannot resolve
 * whose value is inserted into, or escapes, is returned under unresolved, so a reader can check it.
 * Receivers that are not lookups (elements the scripts create, parameters, event targets) are not
 * followed: that is the limit of this analysis.
 */

const acorn = require('acorn');
const markup = require('./markup.cjs');

const INSERTS = {
  append: 'end',
  appendChild: 'end',
  prepend: 'start',
  insertBefore: 'inside',
  before: 'before',
  after: 'after',
  replaceWith: 'replace',
};
const ADJACENT = {
  beforebegin: 'before',
  afterbegin: 'start',
  beforeend: 'end',
  afterend: 'after',
};
// Sides whose content lands in the element's parent, beside the element.
const BESIDE = new Set(['before', 'after', 'replace']);
const EMPTIES = new Set(['replaceChildren']);
const EMPTYING_PROPERTIES = new Set(['textContent', 'innerHTML', 'innerText']);
const CHILDREN = new Set(['children', 'childNodes', 'firstChild', 'lastChild']);
const FIRST_LAST = new Set(['firstElementChild', 'lastElementChild']);
const SIBLINGS = new Set(['nextElementSibling', 'previousElementSibling', 'nextSibling']);
const CREATORS = new Set(['el', 'node', 'createElement']);
// Array and NodeList methods whose callback receives each element, and those returning a subset.
const ITERATES = new Set([
  'forEach',
  'some',
  'every',
  'filter',
  'find',
  'findLast',
  'map',
  'flatMap',
]);
const SUBSETS = new Set(['filter', 'find', 'findLast']);
const WILDCARD = String.fromCharCode(0);
const COLLAPSIBLE_ONLY = /^[ \t\n\r\f]*$/;

function attribute(element, name) {
  const found = element.attributes.find(([key]) => key === name);
  return found ? found[1] : undefined;
}

/** Every element of a parsed page with its parent, in document order. */
function index(tree) {
  const elements = [];
  const parents = new Map();
  (function visit(node) {
    for (const child of node.children) {
      if (child.type !== 'element') continue;
      parents.set(child, node);
      elements.push(child);
      visit(child);
    }
  })(tree);
  const html = tree.children.find(child => child.type === 'element' && child.name === 'html');
  const part = name => html && html.children.find(child => child.name === name);
  return { tree, elements, parents, body: part('body'), head: part('head') };
}

function wildcardMatch(pattern, value) {
  if (value === undefined) return false;
  if (!pattern.includes(WILDCARD)) return pattern === value;
  const escaped = pattern
    .split(WILDCARD)
    .map(piece => piece.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp(`^${escaped}$`).test(value);
}

/** One compound selector (tag, #id, .class, [attr], [attr=value], pseudo-classes ignored). */
function parseCompound(text) {
  const compound = { tag: null, ids: [], classes: [], attributes: [] };
  const pattern =
    /^([a-zA-Z][\w-]*|\*)|#([\w\-\0]+)|\.([\w\-\0]+)|\[([\w-]+)(?:([~|^$*]?=)("[^"]*"|'[^']*'|[^\]]*))?\]|:(?:not|is|where|has)\((?:[^()]|\([^()]*\))*\)|::?[\w-]+(?:\([^)]*\))?/gy;
  let at = 0;
  while (at < text.length) {
    pattern.lastIndex = at;
    const match = pattern.exec(text);
    if (!match || match[0] === '') throw new Error(`selector not understood: ${text}`);
    if (match[1] && at === 0) compound.tag = match[1] === '*' ? null : match[1].toLowerCase();
    if (match[2]) compound.ids.push(match[2]);
    if (match[3]) compound.classes.push(match[3]);
    if (match[4]) {
      const value = match[6] === undefined ? undefined : match[6].replace(/^["']|["']$/g, '');
      compound.attributes.push({ name: match[4].toLowerCase(), operator: match[5], value });
    }
    at = pattern.lastIndex;
  }
  return compound;
}

function matchesCompound(element, compound) {
  if (compound.tag && element.name !== compound.tag) return false;
  if (compound.ids.some(id => !wildcardMatch(id, attribute(element, 'id')))) return false;
  const classes = (attribute(element, 'class') || '').split(/\s+/).filter(Boolean);
  if (compound.classes.some(name => !classes.some(value => wildcardMatch(name, value)))) {
    return false;
  }
  return compound.attributes.every(({ name, operator, value }) => {
    const actual = attribute(element, name);
    if (actual === undefined) return false;
    if (value === undefined || value.includes(WILDCARD)) return true;
    if (operator === '=') return actual === value;
    if (operator === '~=') return actual.split(/\s+/).includes(value);
    if (operator === '^=') return actual.startsWith(value);
    if (operator === '$=') return actual.endsWith(value);
    if (operator === '*=') return actual.includes(value);
    if (operator === '|=') return actual === value || actual.startsWith(`${value}-`);
    return true;
  });
}

/** The elements of the page a selector list matches, optionally within or around some elements. */
function select(page, selector, scope) {
  const out = new Set();
  for (const complex of selector.split(',')) {
    const tokens = complex
      .trim()
      .replace(/\s*>\s*/g, ' > ')
      .split(/\s+/)
      .filter(Boolean);
    const steps = [];
    let combinator = ' ';
    for (const token of tokens) {
      if (token === '>') {
        combinator = '>';
        continue;
      }
      steps.push({ combinator, compound: parseCompound(token) });
      combinator = ' ';
    }
    const matches = (element, step) => {
      if (!matchesCompound(element, steps[step].compound)) return false;
      if (step === 0) return true;
      let parent = page.parents.get(element);
      if (steps[step].combinator === '>') {
        return Boolean(parent && parent.type === 'element' && matches(parent, step - 1));
      }
      for (; parent && parent.name !== '#document'; parent = page.parents.get(parent)) {
        if (matches(parent, step - 1)) return true;
      }
      return false;
    };
    const candidates = scope ? scope : page.elements;
    for (const element of candidates) if (matches(element, steps.length - 1)) out.add(element);
  }
  return out;
}

function descendants(page, roots) {
  const out = [];
  const visit = node => {
    for (const child of node.children) {
      if (child.type !== 'element') continue;
      out.push(child);
      visit(child);
    }
  };
  for (const root of roots) visit(root);
  return out;
}

function ancestorsOrSelf(page, elements) {
  const out = [];
  for (const element of elements) {
    for (let node = element; node && node.name !== '#document'; node = page.parents.get(node)) {
      out.push(node);
    }
  }
  return out;
}

/** A string literal or template literal as a pattern (WILDCARD for each template part). */
function patternOf(node) {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral')
    return node.quasis.map(quasi => quasi.value.cooked).join(WILDCARD);
  return null;
}

function walk(node, visit, parent = null) {
  if (!node || typeof node.type !== 'string') return;
  visit(node, parent);
  for (const key of Object.keys(node)) {
    if (key === 'parent') continue;
    const value = node[key];
    if (Array.isArray(value)) for (const child of value) walk(child, visit, node);
    else if (value && typeof value.type === 'string') walk(value, visit, node);
  }
}

const isFunction = node => /Function/.test(node.type) || node.type === 'Program';

/**
 * { records: [{ file, line, lookup, method, side, elements, escapes, emptiedFirst, inserted,
 *   removedAfter }],
 *   unresolved: [{ file, line, lookup, use, emptiedFirst }] } for a parsed page and its scripts
 * ([{ name, source }]).
 * side is 'start', 'end', 'inside' (insertBefore: anywhere among the children), 'before', 'after'
 * or 'replace' (the element's parent receives the content beside the element) or 'both' (an
 * escape: anything may be inserted anywhere in the element). inserted is the tag of the inserted
 * element when the script creates it in place or in a binding, emptiedFirst says the same element
 * was emptied (replaceChildren, textContent, innerHTML) earlier in the same function, and
 * removedAfter that the inserted binding is removed later in the same function.
 */
function insertions(tree, scripts) {
  const page = index(tree);
  const records = [];
  const unresolved = [];
  for (const { name: file, source } of scripts) {
    const ast = acorn.parse(source, {
      ecmaVersion: 'latest',
      sourceType: 'script',
      locations: true,
    });
    const parents = new Map();
    walk(ast, (node, parent) => parents.set(node, parent));
    const text = node => source.slice(node.start, node.end).replace(/\s+/g, ' ').slice(0, 120);
    const enclosing = node => {
      let scope = parents.get(node);
      while (scope && !isFunction(scope)) scope = parents.get(scope);
      return scope;
    };
    // The ids a variable can hold: a for-of variable over an array of string literals, or a const
    // declared in an enclosing function with a string or template literal.
    const boundIds = identifier => {
      for (let node = parents.get(identifier); node; node = parents.get(node)) {
        if (node.type === 'ForOfStatement') {
          const declared = node.left.type === 'VariableDeclaration' && node.left.declarations[0].id;
          if (!declared || declared.type !== 'Identifier' || declared.name !== identifier.name) {
            continue;
          }
          if (node.right.type !== 'ArrayExpression') return null;
          const ids = node.right.elements.map(patternOf);
          return ids.every(id => id !== null) ? ids : null;
        }
        if (!isFunction(node)) continue;
        if (
          (node.params || []).some(
            param => param.type === 'Identifier' && param.name === identifier.name,
          )
        ) {
          return null;
        }
        let pattern = null;
        walk(node.body || node, candidate => {
          if (pattern !== null || candidate.type !== 'VariableDeclaration') return;
          if (candidate.kind !== 'const') return;
          for (const declarator of candidate.declarations) {
            if (declarator.id.type === 'Identifier' && declarator.id.name === identifier.name) {
              pattern = patternOf(declarator.init);
            }
          }
        });
        if (pattern !== null) return [pattern];
      }
      return null;
    };
    // `const $ = id => document.getElementById(id)`: the lookup helper itself, resolved at each call.
    const isHelperBody = (call, argument) => {
      const parent = parents.get(call);
      return (
        parent &&
        parent.type === 'ArrowFunctionExpression' &&
        parent.body === call &&
        argument &&
        argument.type === 'Identifier' &&
        parent.params.some(param => param.type === 'Identifier' && param.name === argument.name)
      );
    };
    const idLookup = (patterns, call) => {
      if (!patterns) return { elements: null, lookup: text(call) };
      const found = page.elements.filter(element =>
        patterns.some(pattern => wildcardMatch(pattern, attribute(element, 'id'))),
      );
      return { elements: found, lookup: text(call) };
    };
    // What a lookup expression names: { elements } or { elements: null } when unresolved.
    const lookupOf = node => {
      if (node.type === 'MemberExpression' && !node.computed && node.object.type === 'Identifier') {
        if (node.object.name === 'document' && node.property.name === 'body' && page.body) {
          return { elements: [page.body], lookup: 'document.body' };
        }
        if (node.object.name === 'document' && node.property.name === 'head' && page.head) {
          return { elements: [page.head], lookup: 'document.head' };
        }
      }
      if (node.type !== 'CallExpression') return null;
      const callee = node.callee;
      const argument = node.arguments[0];
      const byId =
        (callee.type === 'Identifier' && callee.name === '$') ||
        (callee.type === 'MemberExpression' && callee.property.name === 'getElementById');
      if (byId) {
        if (isHelperBody(node, argument)) return null;
        const pattern = patternOf(argument);
        if (pattern !== null) return idLookup([pattern], node);
        if (argument && argument.type === 'Identifier') return idLookup(boundIds(argument), node);
        return idLookup(null, node);
      }
      if (callee.type !== 'MemberExpression' || callee.computed) return null;
      const method = callee.property.name;
      if (!['querySelector', 'querySelectorAll', 'closest'].includes(method)) return null;
      const selector = patternOf(argument);
      const object = callee.object;
      const onDocument = object.type === 'Identifier' && object.name === 'document';
      if (onDocument && method !== 'closest') {
        return selector === null
          ? { elements: null, lookup: text(node) }
          : { elements: [...select(page, selector)], lookup: text(node) };
      }
      return { relative: method, object, selector, lookup: text(node) };
    };
    // The element sets of the static lookups bound to a name in a function, by the binding node.
    const followed = new Set();
    const record = (fields, elements) => records.push({ file, elements, ...fields });

    function follow(expression, elements, lookup) {
      if (followed.has(expression)) return;
      followed.add(expression);
      let node = expression;
      let parent = parents.get(node);
      while (
        parent &&
        (parent.type === 'ChainExpression' ||
          (parent.type === 'LogicalExpression' && parent.operator !== '&&') ||
          (parent.type === 'ConditionalExpression' && parent.test !== node) ||
          parent.type === 'ParenthesizedExpression')
      ) {
        node = parent;
        parent = parents.get(node);
      }
      if (!parent) return;
      const line = expression.loc.start.line;
      if (parent.type === 'MemberExpression' && parent.object === node && !parent.computed) {
        const property = parent.property.name;
        let up = parents.get(parent);
        let member = parent;
        while (up && up.type === 'ChainExpression') {
          member = up;
          up = parents.get(up);
        }
        const called = up && up.type === 'CallExpression' && up.callee === member;
        if (called && (INSERTS[property] || property.startsWith('insertAdjacent'))) {
          let side = INSERTS[property];
          if (!side) {
            const where = patternOf(up.arguments[0]);
            side = (where && ADJACENT[where.toLowerCase()]) || 'both';
          }
          const insertedNode = property === 'insertBefore' ? up.arguments[0] : up.arguments.at(-1);
          if (elements) {
            record(
              {
                line,
                lookup,
                method: property,
                side,
                escapes: false,
                emptiedFirst: emptiedBefore(expression, up),
                inserted: createdTag(insertedNode, up),
                removedAfter: removedLater(insertedNode, up),
              },
              elements,
            );
          } else {
            unresolved.push({
              file,
              line,
              lookup,
              use: property,
              emptiedFirst: emptiedBefore(expression, up),
            });
          }
          return;
        }
        if (called && ITERATES.has(property)) {
          const callback = up.arguments[0];
          const param = callback && /Function/.test(callback.type) && callback.params[0];
          if (param && param.type === 'Identifier')
            followBinding(param, callback, elements, lookup);
          else if (callback) escape(line, elements, lookup, `${property} with a named callback`);
          if (SUBSETS.has(property)) follow(up, elements, lookup);
          return;
        }
        if (called && ['querySelector', 'querySelectorAll', 'closest'].includes(property)) {
          return;
        }
        if (property === 'parentNode' || property === 'parentElement') {
          const ups = elements && elements.map(element => page.parents.get(element));
          return follow(parent, ups && ups.filter(element => element.name !== '#document'), lookup);
        }
        if (CHILDREN.has(property) || FIRST_LAST.has(property)) {
          return follow(parent, elements && descendants(page, elements), lookup);
        }
        if (SIBLINGS.has(property)) {
          const siblings =
            elements &&
            elements.flatMap(element =>
              page.parents
                .get(element)
                .children.filter(child => child.type === 'element' && child !== element),
            );
          return follow(parent, siblings, lookup);
        }
        return;
      }
      // [...document.querySelectorAll(selector)]: the array holds the same elements.
      if (parent.type === 'SpreadElement' && parents.get(parent).type === 'ArrayExpression') {
        return follow(parents.get(parent), elements, lookup);
      }
      if (parent.type === 'VariableDeclarator' && parent.init === node) {
        if (parent.id.type === 'Identifier')
          followBinding(parent.id, enclosing(parent), elements, lookup);
        return;
      }
      if (parent.type === 'AssignmentExpression' && parent.right === node) {
        if (parent.left.type === 'Identifier') {
          followBinding(parent.left, enclosing(parent), elements, lookup);
          return;
        }
        return escape(line, elements, lookup, 'assigned to a property');
      }
      if (parent.type === 'ForOfStatement' && parent.right === node) {
        const declared =
          parent.left.type === 'VariableDeclaration' && parent.left.declarations[0].id;
        if (declared && declared.type === 'Identifier')
          followBinding(declared, parent, elements, lookup);
        return;
      }
      if (
        parent.type === 'IfStatement' ||
        parent.type === 'UnaryExpression' ||
        parent.type === 'BinaryExpression' ||
        parent.type === 'ExpressionStatement' ||
        (parent.type === 'LogicalExpression' && parent.operator === '&&' && parent.left === node) ||
        (parent.type === 'ConditionalExpression' && parent.test === node)
      ) {
        return;
      }
      if (parent.type === 'NewExpression' && parent.callee.type === 'Identifier') {
        if (parent.callee.name === 'ResizeObserver' || parent.callee.name === 'MutationObserver')
          return;
      }
      if (parent.type === 'CallExpression' && parent.callee.type === 'MemberExpression') {
        const owner = parent.callee;
        const observing = !owner.computed && ['observe', 'contains'].includes(owner.property.name);
        if (observing) return;
        // insertBefore's reference node only says where the content goes in the receiver.
        const reference = !owner.computed && owner.property.name === 'insertBefore';
        if (reference && parent.arguments[1] === node) return;
      }
      escape(line, elements, lookup, parent.type);
    }

    function escape(line, elements, lookup, use) {
      if (elements) {
        record(
          {
            line,
            lookup,
            method: `escapes (${use})`,
            side: 'both',
            escapes: true,
            emptiedFirst: false,
            inserted: null,
            removedAfter: false,
          },
          elements,
        );
      } else unresolved.push({ file, line, lookup, use: `escapes (${use})`, emptiedFirst: false });
    }

    // Every later reference to a binding in its scope is followed like the lookup itself.
    function followBinding(identifier, scope, elements, lookup) {
      if (!scope) return;
      walk(scope, node => {
        if (node.type !== 'Identifier' || node.name !== identifier.name || node === identifier)
          return;
        const parent = parents.get(node);
        if (
          parent &&
          parent.type === 'MemberExpression' &&
          parent.property === node &&
          !parent.computed
        ) {
          return;
        }
        if (parent && parent.type === 'Property' && parent.key === node && !parent.computed) {
          if (!parent.shorthand) return;
        }
        if (parent && parent.type === 'VariableDeclarator' && parent.id === node) return;
        if (parent && parent.type === 'AssignmentExpression' && parent.left === node) return;
        follow(node, elements, lookup);
      });
    }

    // The receiver key of an expression: the bound name or the lookup text.
    function receiverKey(expression) {
      return expression.type === 'Identifier'
        ? `name:${expression.name}`
        : `text:${text(expression)}`;
    }

    function emptiedBefore(expression, call) {
      const scope = enclosing(call);
      const key = receiverKey(expression);
      let emptied = false;
      walk(scope, node => {
        if (emptied || node.end > call.start) return;
        const member = node.type === 'MemberExpression' && !node.computed ? node : null;
        if (!member || receiverKey(member.object) !== key) return;
        const up = parents.get(member);
        if (
          EMPTIES.has(member.property.name) &&
          up.type === 'CallExpression' &&
          up.callee === member
        ) {
          emptied = true;
        }
        if (
          EMPTYING_PROPERTIES.has(member.property.name) &&
          up.type === 'AssignmentExpression' &&
          up.left === member &&
          up.operator === '='
        ) {
          emptied = true;
        }
      });
      return emptied;
    }

    function creation(node) {
      if (!node || node.type !== 'CallExpression') return null;
      const callee = node.callee;
      const name =
        callee.type === 'Identifier' ? callee.name : !callee.computed && callee.property.name;
      if (!CREATORS.has(name)) return null;
      const tag = patternOf(node.arguments[0]);
      return tag && !tag.includes(WILDCARD) ? tag.toLowerCase() : null;
    }

    function createdTag(node, call) {
      if (!node) return null;
      const direct = creation(node);
      if (direct) return direct;
      if (node.type !== 'Identifier') return null;
      let tag = null;
      walk(enclosing(call), candidate => {
        if (tag) return;
        if (candidate.type === 'VariableDeclarator' && candidate.id.type === 'Identifier') {
          if (candidate.id.name === node.name) tag = creation(candidate.init);
        }
      });
      return tag;
    }

    function removedLater(node, call) {
      if (!node || node.type !== 'Identifier') return false;
      let removed = false;
      walk(enclosing(call), candidate => {
        if (removed || candidate.start < call.end) return;
        if (candidate.type !== 'CallExpression' || candidate.callee.type !== 'MemberExpression')
          return;
        const callee = candidate.callee;
        if (callee.object.type === 'Identifier' && callee.object.name === node.name) {
          removed = !callee.computed && callee.property.name === 'remove';
        }
      });
      return removed;
    }

    walk(ast, node => {
      const found = lookupOf(node);
      if (!found) return;
      if (found.relative) {
        // closest() or querySelector() on another lookup is followed from that lookup's elements.
        const base = lookupOf(found.object);
        if (!base || found.selector === null) return;
        if (!base.elements) return;
        const scope =
          found.relative === 'closest'
            ? ancestorsOrSelf(page, base.elements)
            : descendants(page, base.elements);
        return follow(node, [...select(page, found.selector, scope)], found.lookup);
      }
      follow(node, found.elements, found.lookup);
    });
  }
  return { records, unresolved };
}

/**
 * The content beside an edge of an element when whitespace sits there next to inline content
 * (text or a non-block element, past comments and never-rendered elements), else null.
 */
function inlineEdge(element, side) {
  const list = side === 'start' ? element.children : [...element.children].reverse();
  let whitespace = false;
  for (const child of list) {
    if (child.type === 'text') {
      if ((side === 'start' ? /^[ \t\n\r\f]/ : /[ \t\n\r\f]$/).test(child.value)) whitespace = true;
      if (COLLAPSIBLE_ONLY.test(child.value)) continue;
      return whitespace ? `text "${child.value.trim().slice(0, 32)}"` : null;
    }
    if (child.type === 'comment' || child.type === 'doctype') continue;
    if (markup.UNRENDERED.has(child.name)) continue;
    return whitespace && !markup.BLOCK.has(child.name) ? `<${child.name}>` : null;
  }
  return null;
}

/**
 * The content beside an element among its siblings, in one direction ('before' or 'after'), when
 * whitespace sits between them and that content is inline, else null. Content inserted there by
 * before() or after() would have that whitespace between it and inline content.
 */
function inlineBeside(parent, element, direction) {
  const siblings = parent.children;
  const step = direction === 'after' ? 1 : -1;
  let whitespace = false;
  for (let at = siblings.indexOf(element) + step; at >= 0 && at < siblings.length; at += step) {
    const child = siblings[at];
    if (child.type === 'text') {
      if ((step === 1 ? /^[ \t\n\r\f]/ : /[ \t\n\r\f]$/).test(child.value)) whitespace = true;
      if (COLLAPSIBLE_ONLY.test(child.value)) continue;
      return whitespace ? `text "${child.value.trim().slice(0, 32)}"` : null;
    }
    if (child.type === 'comment' || child.type === 'doctype') continue;
    if (markup.UNRENDERED.has(child.name)) continue;
    return whitespace && !markup.BLOCK.has(child.name) ? `<${child.name}>` : null;
  }
  return null;
}

/** The first whitespace gap among an element's children that has inline content beside it. */
function inlineGapInside(element) {
  for (const child of element.children) {
    if (child.type !== 'element') continue;
    const found = inlineBeside(element, child, 'before') || inlineBeside(element, child, 'after');
    if (found) return found;
  }
  return null;
}

/** A readable name: tag, id and classes. */
function describe(element) {
  const id = attribute(element, 'id');
  const classes = (attribute(element, 'class') || '').split(/\s+/).filter(Boolean);
  return `${element.name}${id ? `#${id}` : ''}${classes.map(name => `.${name}`).join('')}`;
}

/**
 * The static containers at risk: each element a script inserts into where whitespace sits next to
 * inline content: at the edge it appends or prepends at, beside the element for before(), after()
 * and replaceWith() (the container is then the parent), and at either edge or between any two
 * children for insertBefore() and an escape. [{ container, edges: { start, end, before, after,
 * inside }, insertions: [record] }] in document order, with only the edges at risk set.
 */
function atRisk(tree, scripts) {
  const page = index(tree);
  const { records } = insertions(tree, scripts);
  const byContainer = new Map();
  for (const entry of records) {
    for (const element of entry.elements) {
      const beside = BESIDE.has(entry.side);
      const container = beside ? page.parents.get(element) : element;
      if (!container || container.type !== 'element' || container.name === '#document') continue;
      if (markup.EXACT.has(container.name) || markup.UNRENDERED.has(container.name)) continue;
      if (container.name === 'select' || container.name === 'datalist') continue;
      const anywhere = entry.side === 'inside' || entry.side === 'both';
      const edges = {
        start: anywhere || entry.side === 'start' ? inlineEdge(container, 'start') : null,
        end: anywhere || entry.side === 'end' ? inlineEdge(container, 'end') : null,
        before:
          beside && entry.side !== 'after' ? inlineBeside(container, element, 'before') : null,
        after: beside && entry.side !== 'before' ? inlineBeside(container, element, 'after') : null,
        inside: anywhere ? inlineGapInside(container) : null,
      };
      if (!Object.values(edges).some(Boolean)) continue;
      if (!byContainer.has(container)) {
        byContainer.set(container, { container, edges: {}, insertions: [] });
      }
      const item = byContainer.get(container);
      for (const [edge, value] of Object.entries(edges)) {
        if (value && !item.edges[edge]) item.edges[edge] = value;
      }
      item.insertions.push(entry);
    }
  }
  return page.elements
    .filter(element => byContainer.has(element))
    .map(element => byContainer.get(element));
}

/** The script files a page loads, in order: the src of each script element, relative. */
function pageScripts(tree) {
  const page = index(tree);
  return page.elements
    .filter(element => element.name === 'script' && attribute(element, 'src'))
    .map(element => attribute(element, 'src').replace(/^\.?\//, ''));
}

module.exports = { insertions, atRisk, inlineEdge, describe, pageScripts, select };
