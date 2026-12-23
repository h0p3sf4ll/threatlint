'use strict';

/**
 * The one loader for the Management scripts, so every suite runs them as index.html does: the
 * kernel first, then each /management*.js tag of index.html in document order, all in one vm
 * context. A script on disk that index.html does not load is never run here, so a test cannot
 * pass on a file the page would not have.
 */

const vm = require('node:vm');
const { FakeElement, loadPublicScript, publicSource } = require('./dom.cjs');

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

class FormAwareElement extends FakeElement {
  get elements() {
    return { namedItem: name => this.querySelector(`[name="${name}"]`) };
  }

  reset() {}
}

function child(document, parent, tag, attributes = {}, text) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  if (text !== undefined) element.textContent = text;
  parent.append(element);
  return element;
}

/** The Metrics AVIT filter form that management.js clones when it boots. */
function aggregateForm(document) {
  const form = document.register('avit-aggregate-form', 'form');
  const scm = child(document, child(document, form, 'label'), 'select', { name: 'scm' });
  child(document, scm, 'option', { value: 'github' }, 'GitHub');
  child(document, scm, 'option', { value: 'ado' }, 'Azure DevOps');
  for (const field of ['organization', 'project', 'repository', 'branch']) {
    child(document, child(document, form, 'label'), 'input', {
      name: field,
      id: `avit-${field}`,
      list: `avit-sg-${field}`,
    });
    child(document, form, 'datalist', { id: `avit-sg-${field}` });
  }
  child(document, child(document, form, 'label'), 'input', { name: 'state' });
  child(document, form, 'button', { type: 'submit' }, 'Load summary');
  child(document, form, 'p', { id: 'avit-aggregate-dirty' });
  child(document, form, 'button', { id: 'avit-aggregate-configure' });
  return form;
}

module.exports = {
  FormAwareElement,
  aggregateForm,
  child,
  managementScripts,
  loadManagementPage,
};
