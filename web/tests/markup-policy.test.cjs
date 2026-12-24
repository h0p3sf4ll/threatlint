'use strict';

/*
 * Feature: the Workbench pages stay compatible with the strict Content-Security-Policy.
 *
 * The servers send script-src 'self'; style-src 'self'. An inline script, a style attribute or
 * an on-event attribute added to index.html or login.html is silently blocked by the browser,
 * so the page breaks without any test failing. This file is the build-time check: a small tag
 * scanner, a policy over its output, the two real pages, and at least one broken fixture per
 * rule that proves the rule bites.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { securityHeaders } = require('../lib/http.cjs');
const { createWebApp } = require('../web-server.cjs');

const PUBLIC = path.join(__dirname, '..', 'public');
const PAGES = ['index.html', 'login.html'];

// ---------------------------------------------------------------------------------------------
// Tag scanner
// ---------------------------------------------------------------------------------------------

// Their content is text, not markup: "<b>" inside a script or a textarea is not an element.
const RAW_TEXT_ELEMENTS = new Set(['script', 'style', 'textarea', 'title']);
const TAG_START = /<(\/?)([a-z][^\s/>]*)/iy;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*)))?/y;

/** Line numbers for offsets that only ever grow, so a 150 kB page is counted once. */
function lineCounter(html) {
  let line = 1;
  let counted = 0;
  return offset => {
    while (counted < offset) {
      if (html[counted] === '\n') line += 1;
      counted += 1;
    }
    return line;
  };
}

/** Reads attributes up to the tag's own ">"; a ">" inside a quoted value does not end the tag. */
function readAttributes(html, start) {
  const attributes = [];
  let index = start;
  while (index < html.length && html[index] !== '>') {
    ATTRIBUTE.lastIndex = index;
    const match = ATTRIBUTE.exec(html);
    if (!match) {
      // Whitespace, a self-closing slash or a stray quote: none of them starts an attribute.
      index += 1;
      continue;
    }
    const value = match[2] ?? match[3] ?? match[4] ?? '';
    attributes.push({ name: match[1].toLowerCase(), value });
    index = ATTRIBUTE.lastIndex;
  }
  return { attributes, end: Math.min(index + 1, html.length) };
}

function endOfRawText(html, name, start) {
  const closer = new RegExp(`</${name}(?=[\\s/>])`, 'ig');
  closer.lastIndex = start;
  const match = closer.exec(html);
  return match ? match.index : html.length;
}

/**
 * Lists every start and end tag in document order as
 * { name, closing, attributes: [{ name, value }], line, text? }.
 * Deliberately not a full HTML parser: it knows comments, quoted attribute values and raw-text
 * elements, which is what the policy below needs.
 */
function scanTags(html) {
  const tags = [];
  const lineAt = lineCounter(html);
  let index = 0;
  while (index < html.length) {
    const open = html.indexOf('<', index);
    if (open === -1) break;
    if (html.startsWith('<!--', open)) {
      const close = html.indexOf('-->', open + 4);
      index = close === -1 ? html.length : close + 3;
      continue;
    }
    TAG_START.lastIndex = open;
    const match = TAG_START.exec(html);
    if (!match) {
      // "<" followed by anything but a name is text or the doctype.
      index = open + 1;
      continue;
    }
    const name = match[2].toLowerCase();
    const { attributes, end } = readAttributes(html, TAG_START.lastIndex);
    const tag = { name, closing: match[1] === '/', attributes, line: lineAt(open) };
    tags.push(tag);
    index = end;
    if (!tag.closing && RAW_TEXT_ELEMENTS.has(name)) {
      index = endOfRawText(html, name, end);
      tag.text = html.slice(end, index);
    }
  }
  return tags;
}

/** The first occurrence wins, as it does in a browser; undefined when the attribute is absent. */
function attribute(tag, name) {
  return tag.attributes.find(entry => entry.name === name)?.value;
}

function keyword(tag, name) {
  return (attribute(tag, name) ?? '').trim().toLowerCase();
}

function tokens(value) {
  return (value ?? '').toLowerCase().split(/\s+/).filter(Boolean);
}

function shown(value) {
  return value === undefined ? 'missing' : `"${value}"`;
}

// ---------------------------------------------------------------------------------------------
// Markup policy
// ---------------------------------------------------------------------------------------------

const RULES = new Set([
  'inline-script',
  'cross-origin-script',
  'style-element',
  'style-attribute',
  'cross-origin-stylesheet',
  'event-handler-attribute',
  'javascript-url',
  'blank-target-without-noopener',
  'password-autocomplete',
  'consent-checked-by-default',
  'duplicate-id',
]);
// The pages hold API tokens and client secrets, never a sign-in password (sign-in is federated),
// so "current-password" is not part of today's vocabulary and would signal a local login form.
const PASSWORD_AUTOCOMPLETE = new Set(['off', 'new-password']);
// The Workbench marks consent boxes four ways today: by id (ensemble-consent), by
// data-field="consent", by a label class (operations-consent), and as a required checkbox.
const CONSENT_NAMING_ATTRIBUTES = ['id', 'name', 'data-field', 'class'];
const NAMED_REFERENCES = { colon: ':', tab: '\t', newline: '\n', amp: '&' };

function decodeReferences(value) {
  const pattern = /&(?:#x([0-9a-f]+)|#([0-9]+)|(colon|tab|newline|amp));?/gi;
  return value.replace(pattern, (whole, hex, decimal, named) => {
    if (named) return NAMED_REFERENCES[named.toLowerCase()];
    const code = Number.parseInt(hex ?? decimal, hex ? 16 : 10);
    return code <= 0x10ffff ? String.fromCodePoint(code) : whole;
  });
}

/**
 * The URL as a browser reads it: character references decoded, tabs and newlines dropped, and
 * leading spaces and control characters ignored. Without this "java&#115;cript:" slips through.
 */
function browserUrl(value) {
  const decoded = decodeReferences(value ?? '');
  return decoded.replace(/[\t\n\r]/g, '').replace(/^[\u0000- ]+/, '');
}

function isJavascriptUrl(value) {
  return /^javascript:/i.test(browserUrl(value));
}

/**
 * Root-relative only. "//host" and "/\host" name another origin, and a relative path would
 * resolve differently under /login and /c/<company>/login, which serve the same file.
 */
function isSameOriginPath(value) {
  return /^\/(?![/\\])/.test(browserUrl(value));
}

function mentionsConsent(value) {
  return /consent/i.test(value ?? '');
}

function isConsentCheckbox(tag, insideConsentLabel) {
  if (tag.name !== 'input' || keyword(tag, 'type') !== 'checkbox') return false;
  const named = CONSENT_NAMING_ATTRIBUTES.some(name => mentionsConsent(attribute(tag, name)));
  return named || insideConsentLabel || attribute(tag, 'required') !== undefined;
}

/** Start tags of the consent checkboxes; document order tells which label encloses a box. */
function consentCheckboxes(tags) {
  const found = [];
  let insideConsentLabel = false;
  for (const tag of tags) {
    if (tag.name === 'label') {
      insideConsentLabel = !tag.closing && mentionsConsent(attribute(tag, 'class'));
    }
    if (!tag.closing && isConsentCheckbox(tag, insideConsentLabel)) found.push(tag);
  }
  return found;
}

function scriptViolations(tag) {
  if (tag.name !== 'script') return [];
  const src = attribute(tag, 'src');
  if (src === undefined) return [['inline-script', '<script> has no src']];
  return isSameOriginPath(src) ? [] : [['cross-origin-script', `src=${shown(src)}`]];
}

function styleViolations(tag) {
  if (tag.name === 'style') return [['style-element', '<style> element']];
  const stylesheet = tag.name === 'link' && tokens(attribute(tag, 'rel')).includes('stylesheet');
  const href = attribute(tag, 'href');
  if (!stylesheet || isSameOriginPath(href)) return [];
  return [['cross-origin-stylesheet', `href=${shown(href)}`]];
}

function attributeViolations(tag) {
  const found = [];
  for (const { name, value } of tag.attributes) {
    const where = `<${tag.name} ${name}=${shown(value)}>`;
    if (name === 'style') found.push(['style-attribute', where]);
    if (name.startsWith('on')) found.push(['event-handler-attribute', where]);
    if (isJavascriptUrl(value)) found.push(['javascript-url', where]);
  }
  return found;
}

function hygieneViolations(tag) {
  const found = [];
  const rel = attribute(tag, 'rel');
  if (keyword(tag, 'target') === '_blank' && !tokens(rel).includes('noopener')) {
    const where = `<${tag.name} target="_blank"> rel=${shown(rel)}`;
    found.push(['blank-target-without-noopener', where]);
  }
  const password = tag.name === 'input' && keyword(tag, 'type') === 'password';
  if (password && !PASSWORD_AUTOCOMPLETE.has(keyword(tag, 'autocomplete'))) {
    found.push(['password-autocomplete', `autocomplete=${shown(attribute(tag, 'autocomplete'))}`]);
  }
  return found;
}

/** Every policy violation in an HTML string, in document order: [{ rule, line, detail }]. */
function markupViolations(html) {
  const violations = [];
  const tags = scanTags(html);
  const consent = new Set(consentCheckboxes(tags));
  const firstLineOfId = new Map();
  for (const tag of tags.filter(candidate => !candidate.closing)) {
    const report = (rule, detail) => {
      // Keeps RULES honest: the "every rule has a failing example" scenario relies on it.
      assert.ok(RULES.has(rule), `unknown rule ${rule}`);
      violations.push({ rule, line: tag.line, detail });
    };
    const checks = [scriptViolations, styleViolations, attributeViolations, hygieneViolations];
    for (const check of checks) {
      for (const [rule, detail] of check(tag)) report(rule, detail);
    }
    const id = attribute(tag, 'id');
    if (consent.has(tag) && attribute(tag, 'checked') !== undefined) {
      report('consent-checked-by-default', `<input id=${shown(id)} checked>`);
    }
    if (id === undefined) continue;
    const firstLine = firstLineOfId.get(id);
    if (firstLine === undefined) firstLineOfId.set(id, tag.line);
    else report('duplicate-id', `id=${shown(id)} first used on line ${firstLine}`);
  }
  return violations;
}

function describeViolation({ rule, line, detail }) {
  return `${rule} at line ${line}: ${detail}`;
}

function rulesAndLines(html) {
  return markupViolations(html).map(({ rule, line }) => ({ rule, line }));
}

function readPage(page) {
  return fs.readFileSync(path.join(PUBLIC, page), 'utf8');
}

function startTags(html) {
  return scanTags(html).filter(tag => !tag.closing);
}

/** Counts start tags without the scanner, so a scanner that lost its place cannot hide it. */
function naiveStartTagCount(html, name) {
  // A comment is consumed whole and captures nothing, so a tag inside one is not counted.
  const commentOrTag = new RegExp(`<!--[\\s\\S]*?-->|<(${name})(?=[\\s/>])`, 'gi');
  return [...html.matchAll(commentOrTag)].filter(match => match[1]).length;
}

// ---------------------------------------------------------------------------------------------
// Content-Security-Policy
// ---------------------------------------------------------------------------------------------

/** Directive name to source list. A repeated directive is ignored, as browsers ignore it. */
function parseCsp(value) {
  const directives = new Map();
  for (const part of String(value ?? '').split(';')) {
    const [name, ...sources] = part.trim().split(/\s+/).filter(Boolean);
    if (name && !directives.has(name.toLowerCase())) directives.set(name.toLowerCase(), sources);
  }
  return directives;
}

/** What would let inline or foreign script and style run; empty for the policy pinned today. */
function cspViolations(value) {
  const violations = [];
  const directives = parseCsp(value);
  for (const name of ['script-src', 'style-src']) {
    // Pinned as explicit directives: falling back to default-src would work today, but one
    // later edit to default-src would then loosen scripts unnoticed.
    if (!directives.has(name)) violations.push(`${name} is missing`);
  }
  for (const [name, sources] of directives) {
    if (!/^(?:script|style)-src(?:-elem|-attr)?$/.test(name)) continue;
    // -elem and -attr override the base directive, so they may tighten it but never widen it.
    const allowed = /-(?:elem|attr)$/.test(name) ? ["'self'", "'none'"] : ["'self'"];
    const widened = sources.length === 0 || sources.some(source => !allowed.includes(source));
    if (widened) violations.push(`${name} is ${sources.join(' ') || 'empty'}`);
  }
  return violations;
}

function assertStrictCsp(policy) {
  assert.deepEqual(cspViolations(policy), []);
  assert.deepEqual(parseCsp(policy).get('script-src'), ["'self'"]);
  assert.deepEqual(parseCsp(policy).get('style-src'), ["'self'"]);
  assert.doesNotMatch(policy, /'unsafe-(?:inline|eval)'/);
  // controls.css draws its select chevron from a data: SVG; nothing else needs data:.
  assert.deepEqual(parseCsp(policy).get('img-src'), ["'self'", 'data:']);
  assert.deepEqual(parseCsp(policy).get('font-src'), ["'self'"]);
}

/**
 * http.cjs does not export its policy, so this reads the header its middleware really sends.
 * That keeps the test valid when the constant is renamed or moved.
 */
function desktopCsp() {
  const sent = new Map();
  const server = { address: () => ({ port: 4321 }) };
  const request = { headers: { host: '127.0.0.1:4321' }, path: '/' };
  const response = { setHeader: (name, value) => sent.set(name.toLowerCase(), value) };
  // The worker gate needs a per-launch secret and is not what this test is about.
  const worker = process.env.THREATLINT_PROFILE_WORKER;
  delete process.env.THREATLINT_PROFILE_WORKER;
  let accepted = false;
  try {
    securityHeaders(server)(request, response, () => {
      accepted = true;
    });
  } finally {
    if (worker !== undefined) process.env.THREATLINT_PROFILE_WORKER = worker;
  }
  assert.equal(accepted, true, 'the loopback guard let the fixture request through');
  return sent.get('content-security-policy');
}

function get(options) {
  return new Promise((resolve, reject) => {
    const request = http.get(options, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.once('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        resolve({ status: response.statusCode, headers: response.headers, body });
      });
    });
    request.on('error', reject);
  });
}

/**
 * web-server.cjs builds its policy inside createWebApp, so the only honest source is a response.
 * Nothing leaves the machine: the gateway listens on loopback and contacts Auth0 lazily.
 */
async function webLoginPage(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-markup-policy-'));
  const origin = 'http://127.0.0.1:3000';
  const auth0 = {
    domain: 'tenant.auth0.test',
    clientId: 'fixture-client',
    audience: 'https://threatlint.dev/api',
  };
  const auth0Fetch = async () => {
    throw new Error('This test must not reach the identity provider');
  };
  const web = createWebApp({ directory, origin, mode: 'process', auth0, auth0Fetch });
  t.after(async () => {
    await web.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  await new Promise(resolve => web.server.listen(0, '127.0.0.1', resolve));
  const { port } = web.server.address();
  // The gateway only answers for its configured origin, whatever port the test happens to get.
  const headers = { Host: new URL(origin).host };
  return get({ host: '127.0.0.1', port, path: '/login', headers });
}

// ---------------------------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------------------------

describe('Feature: a tag scanner the markup policy can rely on', () => {
  it('Scenario: Given a quoted ">" when scanned then the tag does not end there', () => {
    const [tag, ...rest] = scanTags('<a title="1 > 0" href=\'/a>b\' data-x=1>text</a>');
    assert.deepEqual(tag.attributes, [
      { name: 'title', value: '1 > 0' },
      { name: 'href', value: '/a>b' },
      { name: 'data-x', value: '1' },
    ]);
    assert.deepEqual(
      rest.map(({ name, closing }) => [name, closing]),
      [['a', true]],
    );
  });

  it('Scenario: Given mixed case and bare attributes when scanned then they are normalised', () => {
    const [tag] = scanTags('<INPUT Type=CHECKBOX CHECKED hidden = "" />');
    assert.equal(tag.name, 'input');
    assert.equal(tag.closing, false);
    assert.deepEqual(tag.attributes, [
      { name: 'type', value: 'CHECKBOX' },
      { name: 'checked', value: '' },
      { name: 'hidden', value: '' },
    ]);
  });

  it('Scenario: Given a repeated attribute when read then the first value wins', () => {
    const [tag] = scanTags('<a rel="noopener" rel="opener">');
    assert.equal(attribute(tag, 'rel'), 'noopener');
    assert.equal(attribute(tag, 'href'), undefined);
  });

  it('Scenario: Given comments and raw-text elements when scanned then content is skipped', () => {
    const html = [
      '<!doctype html>',
      '<!-- <script>alert(1)</script> -->',
      '<title>a <b> c</title>',
      '<textarea><style>x</style></textarea>',
      '<script src="/a.js">if (a < b) "<p>";</SCRIPT >',
      '<p>1 < 2</p>',
    ].join('\n');
    const tags = scanTags(html);
    const names = tags.map(tag => `${tag.closing ? '/' : ''}${tag.name}`);
    const expected = ['title', '/title', 'textarea', '/textarea', 'script', '/script', 'p', '/p'];
    assert.deepEqual(names, expected);
    assert.equal(tags.find(tag => tag.name === 'script').text, 'if (a < b) "<p>";');
  });

  it('Scenario: Given LF or CRLF endings when scanned then every tag reports its own line', () => {
    for (const newline of ['\n', '\r\n']) {
      const tags = scanTags(['<div', '  class="a">', '<p>', '', '<span>'].join(newline));
      const lines = tags.map(({ name, line }) => [name, line]);
      assert.deepEqual(lines, [
        ['div', 1],
        ['p', 3],
        ['span', 5],
      ]);
    }
  });

  it('Scenario: Given an unterminated tag or comment when scanned then the scan still ends', () => {
    const paragraph = { name: 'p', closing: false, attributes: [], line: 1 };
    assert.deepEqual(scanTags('<p><!-- never closed <script>'), [paragraph]);
    const [link] = scanTags('<a href="/x"');
    assert.deepEqual(link.attributes, [{ name: 'href', value: '/x' }]);
  });
});

describe('Feature: Workbench pages obey the markup policy', () => {
  for (const page of PAGES) {
    it(`Scenario: Given ${page} as shipped when the policy runs then it reports nothing`, () => {
      assert.deepEqual(markupViolations(readPage(page)).map(describeViolation), []);
    });

    it(`Scenario: Given ${page} as shipped when scanned then no tag is lost`, () => {
      const html = readPage(page);
      const last = scanTags(html).at(-1);
      assert.deepEqual([last.name, last.closing], ['html', true]);
      // A scanner that swallowed half the page inside a mis-read quote would also report "clean".
      for (const name of ['script', 'link', 'input', 'a', 'form', 'label', 'button']) {
        const scanned = startTags(html).filter(tag => tag.name === name).length;
        assert.equal(scanned, naiveStartTagCount(html, name), `<${name}> tags seen in ${page}`);
      }
    });
  }

  it('Scenario: Given the Workbench page when scanned then every rule has markup to judge', () => {
    const tags = startTags(readPage('index.html'));
    const count = test => tags.filter(test).length;
    // Zero violations only means something if the page still contains what the rules look at.
    assert.ok(count(tag => tag.name === 'script') > 0, 'scripts');
    const isStylesheet = tag => tokens(attribute(tag, 'rel')).includes('stylesheet');
    assert.ok(count(isStylesheet) > 0, 'stylesheets');
    assert.ok(count(tag => keyword(tag, 'type') === 'password') > 0, 'password inputs');
    assert.ok(count(tag => keyword(tag, 'target') === '_blank') > 0, 'links that open a new tab');
    assert.ok(count(tag => attribute(tag, 'id') !== undefined) > 0, 'ids');
  });

  it('Scenario: Given the Workbench page when consent boxes are collected then all show', () => {
    const boxes = consentCheckboxes(scanTags(readPage('index.html')));
    const found = boxes.map(tag => attribute(tag, 'id') ?? '(no id)');
    // One gate per way of marking consent; if an id is renamed, update it here on purpose.
    for (const id of ['ensemble-consent', 'runtime-authorized', 'coaching-opt-in', '(no id)']) {
      assert.ok(found.includes(id), `${id} is a consent checkbox (found: ${found.join(', ')})`);
    }
  });
});

const CLEAN_FIXTURE = [
  '<!doctype html>',
  '<html lang="en"><head>',
  '<!-- <script>alert(1)</script> <p style="x" onclick="y"> -->',
  '<link rel="icon" href="https://cdn.example/icon.svg">',
  '<link rel="stylesheet" href="/styles.css">',
  '<script src="/app.js" defer></script>',
  '</head><body>',
  '<p title="a > b style=x onclick=y <script>" data-onclick="x" data-style="y">javascript: x</p>',
  '<a href="/report" target="_blank" rel="noreferrer NoOpener">Report</a>',
  '<a href="#main" target="_self">Skip</a>',
  '<input id="token" type="password" autocomplete="off">',
  '<input id="secret" type="PASSWORD" autocomplete="New-Password">',
  '<input id="consent" name="consent" type="checkbox" required>',
  '<label class="consent"><input type="checkbox"></label>',
  '<input id="remember" type="checkbox" checked>',
  '<textarea id="notes"><style>p{}</style><script>x()</script></textarea>',
  '</body></html>',
].join('\n');

/*
 * Deliberately broken pages, as [given, line of the defect, html] per rule. Every fixture is
 * clean except for the named defect, so "exactly it" is checked, not merely "something".
 */
const VIOLATING_FIXTURES = {
  'inline-script': [
    ['an inline script', 2, '<p>ok</p>\n<script>alert(1)</script>'],
    ['an inline JSON data block', 1, '<script type="application/json">{}</script>'],
    ['an inline script after a quoted ">"', 1, '<p title="a > b">ok</p><script>x()</script>'],
  ],
  'cross-origin-script': [
    ['a script from another host', 1, '<script src="https://cdn.example/app.js"></script>'],
    ['a protocol-relative script', 1, '<script src="//cdn.example/app.js"></script>'],
    ['a backslash protocol-relative script', 1, '<script src="/\\cdn.example/app.js"></script>'],
    ['a script host behind a character reference', 1, '<script src="/&#47;cdn.example/a.js">'],
    ['a path-relative script', 1, '<script src="app.js"></script>'],
    ['a script with an empty src', 1, '<script src></script>'],
  ],
  'style-element': [
    ['a style element', 3, '<head>\n<title>x</title>\n<style>p { color: red }</style></head>'],
  ],
  'style-attribute': [
    ['a style attribute', 1, '<p class="note" style="color: red">x</p>'],
    ['an upper-case STYLE attribute', 1, '<P STYLE=color:red>x</P>'],
  ],
  'cross-origin-stylesheet': [
    ['a stylesheet from another host', 1, '<link rel="stylesheet" href="https://fonts.example/c">'],
    [
      'a protocol-relative stylesheet',
      1,
      '<link href="//fonts.example/c" rel="alternate StyleSheet">',
    ],
    ['a stylesheet link without href', 1, '<link rel="stylesheet">'],
  ],
  'event-handler-attribute': [
    ['an onclick attribute', 1, '<button type="button" onclick="go()">Go</button>'],
    ['an onerror after a quoted ">"', 2, '<p>ok</p>\n<img alt="1 > 0" src="/m.svg" OnError=go()>'],
  ],
  'javascript-url': [
    ['a javascript: link', 1, '<a href="javascript:go()">Go</a>'],
    ['a mixed-case javascript: form action', 1, '<form action=" JavaScript:go()"></form>'],
    [
      'a javascript: link behind character references',
      1,
      '<a href="java&#115;cr&#x09;ipt&colon;go()">Go</a>',
    ],
  ],
  'blank-target-without-noopener': [
    ['a new-tab link without rel', 1, '<a href="/report" target="_blank">Report</a>'],
    ['a new-tab link with only noreferrer', 1, '<a href="/r" target="_BLANK" rel="noreferrer">'],
    ['a new-tab form without rel', 1, '<form action="/export" target="_blank"></form>'],
  ],
  'password-autocomplete': [
    ['a password field without autocomplete', 1, '<input id="token" type="password">'],
    ['a password field with autocomplete on', 1, '<input type="password" autocomplete="on">'],
    ['a current-password field', 1, '<input type="password" autocomplete="current-password">'],
  ],
  'consent-checked-by-default': [
    [
      'a pre-checked box whose id says consent',
      1,
      '<input id="ensemble-consent" type="checkbox" checked>',
    ],
    [
      'a pre-checked box whose name says consent',
      1,
      '<input name="marketingConsent" type="checkbox" checked="checked">',
    ],
    [
      'a pre-checked box with data-field consent',
      1,
      '<input data-field="consent" type="checkbox" checked>',
    ],
    [
      'a pre-checked box inside a consent label',
      2,
      '<label class="checkbox-label operations-consent">\n<input type="checkbox" checked></label>',
    ],
    [
      'a pre-checked required box',
      1,
      '<input id="runtime-authorized" type="checkbox" required checked>',
    ],
  ],
  'duplicate-id': [['two elements sharing an id', 2, '<p id="status">a</p>\n<p id="status">b</p>']],
};

describe('Feature: the markup policy reports each kind of violation', () => {
  it('Scenario: Given a page using every allowed form when checked then it is clean', () => {
    assert.deepEqual(markupViolations(CLEAN_FIXTURE).map(describeViolation), []);
  });

  for (const [rule, fixtures] of Object.entries(VIOLATING_FIXTURES)) {
    for (const [given, line, html] of fixtures) {
      it(`Scenario: Given ${given} when the policy runs then it reports exactly ${rule}`, () => {
        assert.deepEqual(rulesAndLines(html), [{ rule, line }]);
      });
    }
  }

  it('Scenario: Given the rule list when compared with the fixtures then none is untested', () => {
    assert.deepEqual(Object.keys(VIOLATING_FIXTURES).sort(), [...RULES].sort());
    for (const [rule, fixtures] of Object.entries(VIOLATING_FIXTURES)) {
      assert.ok(fixtures.length > 0, `${rule} has a failing example`);
    }
  });

  it('Scenario: Given a pre-checked non-consent box when checked then nothing is reported', () => {
    // The Workbench pre-checks scanner toggles; only consent must be an explicit act.
    const toggle = '<label class="checkbox-label"><input id="s" type="checkbox" checked></label>';
    assert.deepEqual(rulesAndLines(toggle), []);
    const afterLabel = '<label class="consent"></label><input type="checkbox" checked>';
    assert.deepEqual(rulesAndLines(afterLabel), []);
  });

  it('Scenario: Given a real page with defects injected when checked then all are found', () => {
    const lines = readPage('login.html').split('\n');
    const body = lines.findIndex(line => line.includes('<body')) + 1;
    assert.ok(body > 0, 'login.html has a body tag');
    lines.splice(body, 0, '<script>injected()</script><p style="color: red" onclick="go()">x</p>');
    const line = body + 1;
    assert.deepEqual(rulesAndLines(lines.join('\n')), [
      { rule: 'inline-script', line },
      { rule: 'style-attribute', line },
      { rule: 'event-handler-attribute', line },
    ]);
  });

  it('Scenario: Given several defects on one page when the policy runs then all are listed', () => {
    const html = [
      '<p id="a" style="x">1</p>',
      '<a id="a" href="javascript:x()" target="_blank" onclick="y()">2</a>',
    ].join('\n');
    assert.deepEqual(markupViolations(html).map(describeViolation), [
      'style-attribute at line 1: <p style="x">',
      'javascript-url at line 2: <a href="javascript:x()">',
      'event-handler-attribute at line 2: <a onclick="y()">',
      'blank-target-without-noopener at line 2: <a target="_blank"> rel=missing',
      'duplicate-id at line 2: id="a" first used on line 1',
    ]);
  });
});

describe('Feature: the servers send the Content-Security-Policy the markup relies on', () => {
  const STRICT = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'";

  it('Scenario: Given the desktop runner when it answers then script, style and font are self and only images add data:', () => {
    assertStrictCsp(desktopCsp());
  });

  it('Scenario: Given the web gateway when it serves login then the same holds', async t => {
    const { status, headers, body } = await webLoginPage(t);
    assert.equal(status, 200);
    assert.equal(body, readPage('login.html'));
    assertStrictCsp(headers['content-security-policy']);
  });

  it('Scenario: Given a strict policy when it is checked then nothing is reported', () => {
    assert.deepEqual(cspViolations(STRICT), []);
    assert.deepEqual(cspViolations(`${STRICT}; script-src-attr 'none'; style-src-elem 'self'`), []);
  });

  // [given, header value, what the check must report]
  const WEAKENED = [
    [
      "script-src with 'unsafe-inline'",
      "script-src 'self' 'unsafe-inline'; style-src 'self'",
      ["script-src is 'self' 'unsafe-inline'"],
    ],
    [
      "script-src with 'unsafe-eval'",
      "script-src 'self' 'unsafe-eval'; style-src 'self'",
      ["script-src is 'self' 'unsafe-eval'"],
    ],
    [
      'script-src with a foreign host',
      "script-src 'self' https://cdn.example; style-src 'self'",
      ["script-src is 'self' https://cdn.example"],
    ],
    [
      "style-src with 'unsafe-inline'",
      "script-src 'self'; style-src 'self' 'unsafe-inline'",
      ["style-src is 'self' 'unsafe-inline'"],
    ],
    [
      'neither script-src nor style-src',
      "default-src 'self'",
      ['script-src is missing', 'style-src is missing'],
    ],
    ['no header at all', undefined, ['script-src is missing', 'style-src is missing']],
    [
      'script-src-elem widening script-src',
      `${STRICT}; script-src-elem 'self' 'unsafe-inline'`,
      ["script-src-elem is 'self' 'unsafe-inline'"],
    ],
    [
      'style-src-attr widening style-src',
      `${STRICT}; Style-Src-Attr 'unsafe-inline'`,
      ["style-src-attr is 'unsafe-inline'"],
    ],
    [
      'a weak script-src placed before the strict one',
      `script-src *; ${STRICT}`,
      ['script-src is *'],
    ],
  ];
  for (const [given, policy, expected] of WEAKENED) {
    it(`Scenario: Given ${given} when the policy is checked then it reports exactly that`, () => {
      assert.deepEqual(cspViolations(policy), expected);
    });
  }
});
