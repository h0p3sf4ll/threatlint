'use strict';

/**
 * One fake DOM and script loader for the front-end tests.
 *
 * The Workbench front end is a set of classic browser scripts, so its tests run the real files
 * from web/public in a vm context against these fakes. Three properties matter more than fidelity:
 *
 * - Secure by default: writing innerHTML (or insertAdjacentHTML / outerHTML) throws unless the
 *   test opts out, so a script that starts rendering provider text as HTML fails its tests.
 * - Honest coverage: loadPublicScript compiles under the file's real path, so
 *   `node --test --experimental-test-coverage` attributes lines to web/public.
 *
 * - Browser-shaped query results: `querySelectorAll` returns a static NodeList with no array
 *   methods, so a script that calls `.find` or `.map` on one fails here as it does in a browser.
 *   Spread it or use Array.from first.
 *
 * Deliberate limits: events bubble but are never captured, `children` is a plain array (so array
 * methods work on it where a browser's HTMLCollection would refuse), and nothing is laid out.
 */

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const PUBLIC_DIR = path.join(__dirname, '..', '..', 'public');
const HTML_GUARD = 'Untrusted HTML must not be rendered';
const BOOLEAN_ATTRIBUTES = ['hidden', 'disabled', 'checked', 'open'];
// Attributes a browser mirrors as a string property of the same name (`for` is the exception).
const REFLECTED_ATTRIBUTES = {
  id: 'id',
  type: 'type',
  name: 'name',
  href: 'href',
  title: 'title',
  role: 'role',
  placeholder: 'placeholder',
  src: 'src',
  alt: 'alt',
  target: 'target',
  rel: 'rel',
  for: 'htmlFor',
};

const camelCase = name => name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());

function detach(node) {
  const parent = node.parentNode;
  if (!parent) return;
  parent.childNodes.splice(parent.childNodes.indexOf(node), 1);
  node.parentNode = null;
}

class FakeText {
  constructor(text) {
    this.data = String(text);
    this.parentNode = null;
  }

  get nodeType() {
    return 3;
  }

  get textContent() {
    return this.data;
  }

  set textContent(value) {
    this.data = String(value ?? '');
  }

  remove() {
    detach(this);
  }
}

class FakeClassList {
  #element;

  constructor(element) {
    this.#element = element;
  }

  #names() {
    return this.#element.className.split(/\s+/).filter(Boolean);
  }

  get length() {
    return this.#names().length;
  }

  get value() {
    return this.#element.className;
  }

  contains(name) {
    return this.#names().includes(name);
  }

  add(...names) {
    this.#element.className = [...new Set([...this.#names(), ...names])].join(' ');
  }

  remove(...names) {
    this.#element.className = this.#names()
      .filter(name => !names.includes(name))
      .join(' ');
  }

  toggle(name, force) {
    const present = force ?? !this.contains(name);
    if (present) this.add(name);
    else this.remove(name);
    return present;
  }

  [Symbol.iterator]() {
    return this.#names()[Symbol.iterator]();
  }
}

// --- Selectors: tag, #id, .class, [attr], [attr=value], :checked, :disabled, :enabled, joined by
// descendant or child combinators and comma lists. Anything else throws, so a test can never
// pass because an unsupported selector quietly matched nothing.

const SIMPLE_SELECTOR = new RegExp(
  [
    '^(?:(\\*|[a-zA-Z][\\w-]*)', // tag
    '#([\\w-]+)', // id
    '\\.([\\w-]+)', // class
    '\\[\\s*([\\w-]+)\\s*(?:=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\]\\s]+))\\s*)?\\]', // attribute
    ':([a-z-]+))', // pseudo-class
  ].join('|'),
);
// One compound selector or one `>`; [brackets] may hold spaces and `>` inside a quoted value.
const SELECTOR_TOKEN = /\s*(?:((?:\[[^\]]*\]|[^\s>[\]])+)|(>))\s*/y;
const PSEUDO_CLASSES = {
  checked: element => element.checked,
  disabled: element => element.disabled,
  enabled: element => !element.disabled,
};

function unsupported(selector) {
  return new Error(`Unsupported selector for the fake DOM: ${JSON.stringify(selector)}`);
}

function parseCompound(text, selector) {
  const compound = { tag: null, id: null, classes: [], attributes: [], pseudos: [] };
  let rest = text;
  while (rest) {
    const match = SIMPLE_SELECTOR.exec(rest);
    if (!match) throw unsupported(selector);
    const [whole, tag, id, className, attribute, double, single, bare, pseudo] = match;
    if (tag && tag !== '*') compound.tag = tag.toUpperCase();
    if (id) compound.id = id;
    if (className) compound.classes.push(className);
    if (attribute) compound.attributes.push({ name: attribute, value: double ?? single ?? bare });
    if (pseudo && !PSEUDO_CLASSES[pseudo]) throw unsupported(selector);
    if (pseudo) compound.pseudos.push(PSEUDO_CLASSES[pseudo]);
    rest = rest.slice(whole.length);
  }
  return compound;
}

function parseComplex(text, selector) {
  const steps = [];
  let combinator = null;
  let position = 0;
  while (position < text.length) {
    SELECTOR_TOKEN.lastIndex = position;
    const match = SELECTOR_TOKEN.exec(text);
    if (!match) throw unsupported(selector);
    position = SELECTOR_TOKEN.lastIndex;
    if (match[2]) {
      if (!steps.length || combinator) throw unsupported(selector);
      combinator = '>';
      continue;
    }
    const compound = parseCompound(match[1], selector);
    steps.push({ combinator: steps.length ? combinator || ' ' : null, compound });
    combinator = null;
  }
  if (!steps.length || combinator) throw unsupported(selector);
  return steps;
}

const selectorCache = new Map();

function parseSelector(selector) {
  const text = String(selector);
  if (!selectorCache.has(text)) {
    // A comma inside [brackets] belongs to an attribute value, not to the selector list.
    const alternatives = text.split(/,(?![^[]*\])/);
    selectorCache.set(
      text,
      alternatives.map(part => parseComplex(part.trim(), text)),
    );
  }
  return selectorCache.get(text);
}

function matchesCompound(element, compound) {
  if (compound.tag && element.tagName !== compound.tag) return false;
  if (compound.id !== null && element.id !== compound.id) return false;
  if (!compound.classes.every(name => element.classList.contains(name))) return false;
  if (!compound.pseudos.every(test => test(element))) return false;
  return compound.attributes.every(({ name, value }) => {
    const actual = element.getAttribute(name);
    return actual !== null && (value === undefined || actual === value);
  });
}

function matchesSteps(element, steps, index) {
  if (!matchesCompound(element, steps[index].compound)) return false;
  if (index === 0) return true;
  if (steps[index].combinator === '>') {
    const parent = element.parentNode;
    return parent instanceof FakeElement && matchesSteps(parent, steps, index - 1);
  }
  for (let ancestor = element.parentNode; ancestor; ancestor = ancestor.parentNode) {
    if (matchesSteps(ancestor, steps, index - 1)) return true;
  }
  return false;
}

const matchesSelector = (element, alternatives) =>
  alternatives.some(steps => matchesSteps(element, steps, steps.length - 1));

/**
 * A static list shaped like the NodeList a browser's querySelectorAll returns: indexed, `length`,
 * `item`, `forEach`, `entries`, `keys`, `values` and iterable, with no array methods.
 */
class FakeNodeList {
  #items;

  constructor(items) {
    this.#items = items;
    items.forEach((item, index) =>
      Object.defineProperty(this, index, { value: item, enumerable: true }),
    );
    Object.freeze(this);
  }

  get length() {
    return this.#items.length;
  }

  item(index) {
    return this.#items[index] ?? null;
  }

  forEach(callback, thisArg) {
    this.#items.forEach((node, index) => callback.call(thisArg, node, index, this));
  }

  entries() {
    return this.#items.entries();
  }

  keys() {
    return this.#items.keys();
  }

  values() {
    return this.#items.values();
  }

  [Symbol.iterator]() {
    return this.#items.values();
  }
}

/** Every element below `root` in document order, optionally filtered. */
function descendants(root, predicate = () => true) {
  const found = [];
  const visit = node => {
    for (const child of node.children) {
      if (predicate(child)) found.push(child);
      visit(child);
    }
  };
  visit(root);
  return found;
}

// --- Events. Node's EventTarget knows nothing about a tree and reports `currentTarget` as null
// to every listener after the first, so both are pinned on the event while it is delivered.

function pin(event, name, value) {
  Object.defineProperty(event, name, { value, configurable: true });
}

/** Dispatches `event` from `origin` to each receiver in turn, as far as it is allowed to travel. */
function deliver(event, origin, receivers) {
  pin(event, 'target', origin);
  for (const receiver of receivers) {
    pin(event, 'currentTarget', receiver);
    EventTarget.prototype.dispatchEvent.call(receiver, event);
    if (!event.bubbles || event.cancelBubble) break;
  }
  pin(event, 'currentTarget', null);
  return !event.defaultPrevented;
}

class FakeElement extends EventTarget {
  #flags = { hidden: false, disabled: false, checked: false };
  #value;
  #html = '';

  /**
   * @param {string} tag
   * @param {{ allowInnerHTML?: boolean, ownerDocument?: object }} [options] allowInnerHTML is the
   *   explicit opt-out from the HTML guard, for the rare script that renders sanitised markup.
   */
  constructor(tag = 'div', options = {}) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.localName = String(tag).toLowerCase();
    this.ownerDocument = options.ownerDocument || null;
    this.allowInnerHTML = options.allowInnerHTML ?? this.ownerDocument?.allowInnerHTML ?? false;
    this.parentNode = null;
    this.childNodes = [];
    this.attributes = new Map();
    this.dataset = {};
    this.style = {};
    this.className = '';
    this.classList = new FakeClassList(this);
    this.scrollTop = 0;
    this.scrollHeight = 0;
    this.clientHeight = 0;
  }

  get nodeType() {
    return 1;
  }

  // --- Text and the HTML guard

  get textContent() {
    return this.childNodes.map(node => node.textContent).join('');
  }

  set textContent(value) {
    const text = String(value ?? '');
    this.replaceChildren(...(text ? [new FakeText(text)] : []));
  }

  /** Text set or appended directly on this element, without its child elements' text. */
  get ownText() {
    const texts = this.childNodes.filter(node => node instanceof FakeText);
    return texts.map(node => node.data).join('');
  }

  #guardHtml(sink) {
    if (this.allowInnerHTML) return;
    const label = this.id ? `<${this.localName} id="${this.id}">` : `<${this.localName}>`;
    throw new Error(
      `${HTML_GUARD}: ${sink} was written on ${label}. Render text with textContent, ` +
        'or pass { allowInnerHTML: true } when the markup is sanitised on purpose.',
    );
  }

  get innerHTML() {
    return this.#html;
  }

  set innerHTML(value) {
    this.#guardHtml('innerHTML');
    this.replaceChildren();
    this.#html = String(value);
  }

  set outerHTML(_value) {
    this.#guardHtml('outerHTML');
  }

  insertAdjacentHTML(_position, value) {
    this.#guardHtml('insertAdjacentHTML');
    this.#html += String(value);
  }

  // --- Tree

  get children() {
    return this.childNodes.filter(node => node instanceof FakeElement);
  }

  get childElementCount() {
    return this.children.length;
  }

  get firstChild() {
    return this.childNodes[0] ?? null;
  }

  get lastChild() {
    return this.childNodes.at(-1) ?? null;
  }

  get firstElementChild() {
    return this.childNodes.find(node => node instanceof FakeElement) ?? null;
  }

  get lastElementChild() {
    return this.childNodes.findLast(node => node instanceof FakeElement) ?? null;
  }

  get parentElement() {
    return this.parentNode;
  }

  #sibling(offset) {
    const siblings = this.parentNode ? this.parentNode.children : [];
    const index = siblings.indexOf(this);
    return index < 0 ? null : (siblings[index + offset] ?? null);
  }

  get nextElementSibling() {
    return this.#sibling(1);
  }

  get previousElementSibling() {
    return this.#sibling(-1);
  }

  // `position` is asked for the index only after the moved nodes have left the tree: an index
  // taken earlier is one too high whenever an earlier sibling is among them.
  #insert(values, position) {
    const nodes = values.map(value => {
      // A browser stringifies anything that is not a node, so `append(undefined)` shows up too.
      const isNode = value instanceof FakeElement || value instanceof FakeText;
      const node = isNode ? value : new FakeText(value);
      detach(node);
      node.parentNode = this;
      return node;
    });
    this.childNodes.splice(position(), 0, ...nodes);
    // A select with no chosen value shows its first option.
    const shown = this.tagName === 'SELECT' && !this.value ? this.children[0]?.value : '';
    if (shown) this.value = shown;
  }

  #indexOrEnd(reference) {
    const index = this.childNodes.indexOf(reference);
    return index < 0 ? this.childNodes.length : index;
  }

  /** The nearest sibling in one direction that is not itself being moved (the DOM's "viable"). */
  #viableSibling(step, moved) {
    const siblings = this.parentNode.childNodes;
    let index = siblings.indexOf(this) + step;
    while (siblings[index] && moved.includes(siblings[index])) index += step;
    return siblings[index] ?? null;
  }

  append(...values) {
    this.#insert(values, () => this.childNodes.length);
  }

  appendChild(node) {
    this.append(node);
    return node;
  }

  prepend(...values) {
    this.#insert(values, () => 0);
  }

  replaceChildren(...values) {
    for (const node of this.childNodes) node.parentNode = null;
    this.childNodes = [];
    this.#html = '';
    this.#insert(values, () => 0);
  }

  insertBefore(node, reference) {
    // Stand-ins handed out by getElementById are not joined into one tree, so a reference that
    // is not a child means "append" here where a browser would throw.
    const siblings = this.childNodes;
    // Inserting a node before itself leaves it where it is.
    const anchor = reference === node ? siblings[siblings.indexOf(node) + 1] : reference;
    this.#insert([node], () => this.#indexOrEnd(anchor));
    return node;
  }

  before(...values) {
    const parent = this.parentNode;
    if (!parent) return;
    const previous = this.#viableSibling(-1, values);
    parent.#insert(values, () => (previous ? parent.childNodes.indexOf(previous) + 1 : 0));
  }

  after(...values) {
    const parent = this.parentNode;
    if (!parent) return;
    const next = this.#viableSibling(1, values);
    parent.#insert(values, () => parent.#indexOrEnd(next));
  }

  replaceWith(...values) {
    const parent = this.parentNode;
    if (!parent) return;
    const next = this.#viableSibling(1, values);
    detach(this);
    parent.#insert(values, () => parent.#indexOrEnd(next));
  }

  remove() {
    detach(this);
  }

  removeChild(node) {
    if (node.parentNode === this) detach(node);
    return node;
  }

  contains(node) {
    for (let current = node; current; current = current.parentNode) {
      if (current === this) return true;
    }
    return false;
  }

  cloneNode(deep = false) {
    const copy = new this.constructor(this.localName, {
      ownerDocument: this.ownerDocument,
      allowInnerHTML: this.allowInnerHTML,
    });
    for (const [name, value] of this.attributes) copy.attributes.set(name, value);
    Object.assign(copy.dataset, this.dataset);
    Object.assign(copy.style, this.style);
    copy.className = this.className;
    for (const name of BOOLEAN_ATTRIBUTES) {
      if (this[name] !== undefined) copy[name] = this[name];
    }
    if (this.#value !== undefined) copy.value = this.#value;
    if (!deep) return copy;
    const cloneChild = node =>
      node instanceof FakeText ? new FakeText(node.data) : node.cloneNode(true);
    copy.append(...this.childNodes.map(cloneChild));
    return copy;
  }

  // --- Form state: assignments are coerced the way a browser coerces them.

  get value() {
    if (this.#value !== undefined) return this.#value;
    const attribute = this.attributes.get('value');
    if (attribute !== undefined) return attribute;
    return this.tagName === 'OPTION' ? this.textContent : '';
  }

  set value(value) {
    this.#value = String(value ?? '');
  }

  get hidden() {
    return this.#flags.hidden;
  }

  set hidden(value) {
    this.#flags.hidden = Boolean(value);
  }

  get disabled() {
    return this.#flags.disabled;
  }

  set disabled(value) {
    this.#flags.disabled = Boolean(value);
    // With the browser's focus rules, disabling the focused control drops the focus to the body.
    const page = this.ownerDocument;
    if (this.#flags.disabled && page?.focusRules && page.activeElement === this) {
      this.focused = false;
      page.activeElement = page.body;
    }
  }

  get checked() {
    return this.#flags.checked;
  }

  set checked(value) {
    this.#flags.checked = Boolean(value);
  }

  // --- Attributes

  setAttribute(name, value) {
    const text = String(value);
    if (name.startsWith('data-')) this.dataset[camelCase(name.slice(5))] = text;
    else if (name === 'class') this.className = text;
    else if (BOOLEAN_ATTRIBUTES.includes(name)) this[name] = true;
    else this.attributes.set(name, text);
  }

  getAttribute(name) {
    if (name.startsWith('data-')) return this.dataset[camelCase(name.slice(5))] ?? null;
    if (name === 'class') return this.className || null;
    if (BOOLEAN_ATTRIBUTES.includes(name)) return this[name] ? '' : null;
    if (name === 'value' && this.#value !== undefined) return this.#value;
    return this.attributes.get(name) ?? null;
  }

  hasAttribute(name) {
    return this.getAttribute(name) !== null;
  }

  removeAttribute(name) {
    if (name.startsWith('data-')) delete this.dataset[camelCase(name.slice(5))];
    else if (name === 'class') this.className = '';
    else if (BOOLEAN_ATTRIBUTES.includes(name)) this[name] = false;
    else this.attributes.delete(name);
  }

  toggleAttribute(name, force) {
    const present = force ?? !this.hasAttribute(name);
    if (present) this.setAttribute(name, '');
    else this.removeAttribute(name);
    return present;
  }

  // --- Queries

  matches(selector) {
    return matchesSelector(this, parseSelector(selector));
  }

  closest(selector) {
    const alternatives = parseSelector(selector);
    for (let current = this; current; current = current.parentNode) {
      if (matchesSelector(current, alternatives)) return current;
    }
    return null;
  }

  querySelectorAll(selector) {
    const alternatives = parseSelector(selector);
    return new FakeNodeList(descendants(this, element => matchesSelector(element, alternatives)));
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }

  // --- Events

  /**
   * A bubbling event travels up the ancestors, and on to the document when the top of the chain
   * is on the page (the body or one of the document's stand-ins). The route is fixed before the
   * first listener runs, as in a browser, so a handler that re-renders the list still lets a
   * delegated listener hear the event. There is no capture phase.
   */
  dispatchEvent(event) {
    const route = [this];
    for (let ancestor = this.parentNode; ancestor; ancestor = ancestor.parentNode) {
      route.push(ancestor);
    }
    const page = this.ownerDocument;
    if (page?.holds(route.at(-1))) route.push(page);
    return deliver(event, this, route);
  }

  // --- Behaviour a script may call; each leaves a trace a test can assert on.

  click() {
    // A disabled control swallows clicks in a browser, so a locked button cannot be driven here.
    if (!this.disabled) this.dispatchEvent(new Event('click', { bubbles: true, cancelable: true }));
  }

  focus() {
    // With the browser's focus rules, a disabled control takes no focus.
    if (this.ownerDocument?.focusRules && this.disabled) return;
    this.focused = true;
    if (this.ownerDocument) this.ownerDocument.activeElement = this;
  }

  blur() {
    this.focused = false;
    if (this.ownerDocument?.activeElement === this) this.ownerDocument.activeElement = null;
  }

  scrollIntoView() {
    this.scrolled = true;
  }

  // `open` stays undefined until a script opens or closes the element, so a test can tell
  // "never touched" from "closed again".
  showModal() {
    this.open = true;
  }

  show() {
    this.open = true;
  }

  close() {
    this.open = false;
  }

  reset() {}

  reportValidity() {
    return true;
  }

  checkValidity() {
    return true;
  }
}

for (const [attribute, property] of Object.entries(REFLECTED_ATTRIBUTES)) {
  Object.defineProperty(FakeElement.prototype, property, {
    configurable: true,
    get() {
      return this.attributes.get(attribute) ?? '';
    },
    set(value) {
      this.attributes.set(attribute, String(value));
    },
  });
}

class FakeDocument extends EventTarget {
  /**
   * @param {object} [options]
   * @param {Array<string | { id: string, tag?: string }>} [options.ids] stand-ins for the page's
   *   static elements; see idsFromIndexHtml().
   * @param {boolean} [options.autoCreate] hand out a new stand-in for any id a script asks for.
   * @param {string} [options.readyState] defaults to 'complete'.
   * @param {boolean} [options.allowInnerHTML] opt every element of this document out of the guard.
   * @param {typeof FakeElement} [options.Element] a FakeElement subclass for local extensions.
   * @param {boolean} [options.focusRules] the browser's focus rules for disabled controls: focus()
   *   on one does nothing, and disabling the focused one moves the focus to the body. Off by
   *   default, so a script's focus calls are traced as they are made.
   */
  constructor(options = {}) {
    super();
    this.Element = options.Element || FakeElement;
    this.focusRules = options.focusRules ?? false;
    this.autoCreate = options.autoCreate ?? false;
    this.readyState = options.readyState ?? 'complete';
    this.allowInnerHTML = options.allowInnerHTML ?? false;
    this.activeElement = null;
    this.nodes = new Map();
    this.body = this.createElement('body');
    for (const entry of options.ids || []) {
      if (typeof entry === 'string') this.register(entry);
      else this.register(entry.id, entry.tag);
    }
  }

  createElement(tag) {
    return new this.Element(tag, { ownerDocument: this });
  }

  dispatchEvent(event) {
    return deliver(event, this, [this]);
  }

  createTextNode(text) {
    return new FakeText(text);
  }

  /** Adds (or returns) the stand-in for a static element of the page. */
  register(id, tag = 'div') {
    if (!this.nodes.has(id)) {
      const element = this.createElement(tag);
      element.id = id;
      this.nodes.set(id, element);
    }
    return this.nodes.get(id);
  }

  #roots() {
    return [this.body, ...this.nodes.values()];
  }

  /** Whether `root` is the body or a stand-in, which is what "on the page" means here. */
  holds(root) {
    return root === this.body || this.nodes.get(root.id) === root;
  }

  getElementById(id) {
    const known = this.nodes.get(id);
    if (known) return known;
    for (const root of this.#roots()) {
      const found = descendants(root, element => element.id === id)[0];
      if (found) return found;
    }
    return this.autoCreate ? this.register(id) : null;
  }

  querySelectorAll(selector) {
    // Stand-ins are not attached to the body, so each one is searched as if it were on the page.
    const alternatives = parseSelector(selector);
    const found = new Set();
    for (const root of this.#roots()) {
      if (root !== this.body && matchesSelector(root, alternatives)) found.add(root);
      for (const element of root.querySelectorAll(selector)) found.add(element);
    }
    return new FakeNodeList([...found]);
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

const createDocument = options => new FakeDocument(options);

/** CustomEvent for vm contexts, which have no DOM globals of their own. */
class DetailEvent extends Event {
  constructor(name, init = {}) {
    super(name, init ?? {});
    this.detail = init?.detail;
  }
}

/** Lets pending promise chains and immediates run; repeat for work that re-queues itself. */
async function settle(turns = 1) {
  for (let turn = 0; turn < turns; turn++) {
    await new Promise(resolve => setImmediate(resolve));
  }
}

/** A fetch result. `ok` follows `status` unless given; a bare `{ ok: false }` reads as a 500. */
function response(data, init = {}) {
  const status = init.status ?? (init.ok === false ? 500 : 200);
  const ok = init.ok ?? (status >= 200 && status < 300);
  return {
    ok,
    status,
    json: async () => data,
    text: async () => (typeof data === 'string' ? data : JSON.stringify(data)),
  };
}

/** Values built inside a vm context have foreign prototypes; compare them as plain data. */
const plain = value => JSON.parse(JSON.stringify(value));

/** localStorage / sessionStorage over a Map the test can inspect. */
function createStorage(entries = new Map()) {
  return {
    getItem: key => entries.get(key) ?? null,
    setItem: (key, value) => {
      entries.set(key, String(value));
    },
    removeItem: key => {
      entries.delete(key);
    },
    clear: () => entries.clear(),
  };
}

function publicPath(name) {
  const file = path.resolve(PUBLIC_DIR, name);
  const inside = path.relative(PUBLIC_DIR, file);
  if (!inside || inside.startsWith('..') || path.isAbsolute(inside)) {
    throw new Error(`${JSON.stringify(name)} is not a file inside web/public`);
  }
  return file;
}

const sources = new Map();

/** The text of a file in web/public, read once per test process. */
function publicSource(name) {
  const file = publicPath(name);
  if (!sources.has(file)) sources.set(file, fs.readFileSync(file, 'utf8'));
  return sources.get(file);
}

/** The id and tag of every element with an id in `html`, for createDocument({ ids }). */
function idsFromHtml(html) {
  const opening = /<([a-zA-Z][\w-]*)\b[^<>]*?\sid="([^"]+)"/g;
  const tags = new Map([...html.matchAll(opening)].map(match => [match[2], match[1]]));
  // An id whose opening tag the pattern above cannot read still gets a stand-in.
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map(match => match[1]);
  return [...new Set(ids)].map(id => ({ id, tag: (tags.get(id) || 'div').toLowerCase() }));
}

/** Stand-ins for every static element of the Workbench page (web/public/index.html). */
const idsFromIndexHtml = () => idsFromHtml(publicSource('index.html'));

/**
 * Swaps one exact piece of a script for a test seam and pads the seam to the same length, so
 * every later character keeps its offset and coverage still lands on the right lines.
 */
function replaceOnce(source, find, replacement) {
  if (source.split(find).length !== 2) {
    throw new Error(`Expected exactly one occurrence of ${JSON.stringify(find)}`);
  }
  if (replacement.length > find.length) {
    throw new Error('The replacement must be no longer than the text it replaces');
  }
  return source.replace(find, () => replacement.padEnd(find.length));
}

const scripts = new Map();

/**
 * Runs the real web/public script `name` in a vm context and returns that context.
 *
 * `globals` becomes the script's global object: pass exactly what the page would provide
 * (document, window, fetch, ...). Pass a context returned by an earlier call to load several
 * scripts into one page. The script is compiled with its absolute path as the file name, which
 * is what makes Node's coverage report (and stack traces) point at web/public.
 *
 * @param {string} name file name relative to web/public
 * @param {object} [globals]
 * @param {{ transform?: (source: string) => string }} [options] transform edits the source
 *   before it runs (to expose a test seam). Keep its length unchanged (see replaceOnce), or
 *   coverage after the edit is attributed to the wrong lines.
 */
function loadPublicScript(name, globals = {}, options = {}) {
  const file = publicPath(name);
  const original = publicSource(name);
  const source = options.transform ? options.transform(original) : original;
  const key = `${file}\0${source}`;
  if (!scripts.has(key)) scripts.set(key, new vm.Script(source, { filename: file }));
  const context = vm.isContext(globals) ? globals : vm.createContext(globals);
  scripts.get(key).runInContext(context);
  return context;
}

const kernelPages = new WeakSet();

/**
 * loadPublicScript for a script that uses window.ThreatlintKernel: runs web/public/ui-kernel.js
 * into the page first, once per context (as index.html loads it before every user), then the
 * script. Takes the same arguments and returns the context. A page the test already loaded the
 * kernel into (window.ThreatlintKernel is set) does not run it again.
 */
function loadWithKernel(name, globals = {}, options = {}) {
  const context = vm.isContext(globals) ? globals : vm.createContext(globals);
  if (!kernelPages.has(context) && !context.window?.ThreatlintKernel) {
    loadPublicScript('ui-kernel.js', context);
  }
  kernelPages.add(context);
  return loadPublicScript(name, context, options);
}

module.exports = {
  DetailEvent,
  FakeDocument,
  FakeElement,
  FakeNodeList,
  FakeText,
  HTML_GUARD,
  PUBLIC_DIR,
  createDocument,
  createStorage,
  descendants,
  idsFromHtml,
  idsFromIndexHtml,
  loadPublicScript,
  loadWithKernel,
  plain,
  publicSource,
  replaceOnce,
  response,
  settle,
};
