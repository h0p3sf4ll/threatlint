'use strict';

/** Calls visit(node, ancestors) for every node of an acorn tree, ancestors nearest last. */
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

/** The same-origin scripts a page loads, in order. */
const pageScripts = html => [...html.matchAll(/<script src="\/([^"]+)"/g)].map(match => match[1]);

module.exports = { walk, pageScripts };
