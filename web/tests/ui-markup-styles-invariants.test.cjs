'use strict';

/*
 * Feature: the static Workbench and login markup keeps its security and wiring contracts.
 *
 * Characterization pins for web/public/index.html and login.html: script and stylesheet order,
 * credential fields, safe defaults, new-tab links, views that ship hidden, the view registry,
 * the synthetic-demo labelling and the root-relative asset URLs of the login page. The pages are
 * read as files; nothing is served and no browser runs.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { idsFromIndexHtml } = require('./helpers/dom.cjs');

const PUBLIC = path.join(__dirname, '..', 'public');
const VOID = new Set([
  'area',
  'base',
  'br',
  'col',
  'embed',
  'hr',
  'img',
  'input',
  'link',
  'meta',
  'source',
  'track',
  'wbr',
]);
const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title']);
const TOKEN = /<!--[\s\S]*?-->|<(\/?)([a-zA-Z][\w-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g;
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function readPublic(name) {
  return fs.readFileSync(path.join(PUBLIC, name), 'utf8');
}

function readAttributes(text) {
  const attributes = new Map();
  for (const match of text.matchAll(ATTRIBUTE)) {
    const name = match[1].toLowerCase();
    if (!attributes.has(name)) attributes.set(name, match[2] ?? match[3] ?? match[4] ?? '');
  }
  return attributes;
}

/** Elements in document order with parent links and their collected text. */
function parsePage(html) {
  const elements = [];
  const stack = [];
  const appendText = text => {
    for (const open of stack) open.text += text;
  };
  let index = 0;
  TOKEN.lastIndex = 0;
  for (let match = TOKEN.exec(html); match; match = TOKEN.exec(html)) {
    appendText(html.slice(index, match.index));
    index = TOKEN.lastIndex;
    if (match[0].startsWith('<!--')) continue;
    const name = match[2].toLowerCase();
    if (match[1] === '/') {
      const at = stack.map(element => element.name).lastIndexOf(name);
      if (at !== -1) stack.length = at;
      continue;
    }
    const parent = stack.at(-1) ?? null;
    const element = { name, attributes: readAttributes(match[3]), parent, text: '' };
    elements.push(element);
    if (VOID.has(name) || match[3].trim().endsWith('/')) continue;
    if (RAW_TEXT.has(name)) {
      const close = html.toLowerCase().indexOf(`</${name}`, index);
      const end = close === -1 ? html.length : close;
      element.text = html.slice(index, end);
      index = end;
      TOKEN.lastIndex = end;
      continue;
    }
    stack.push(element);
  }
  return elements;
}

const attr = (element, name) => element.attributes.get(name);
const has = (element, name) => element.attributes.has(name);
const classes = element => (attr(element, 'class') ?? '').split(/\s+/).filter(Boolean);
const text = element => element.text.replace(/\s+/g, ' ').trim();

function ancestors(element) {
  const found = [];
  for (let node = element.parent; node; node = node.parent) found.push(node);
  return found;
}

function page(name) {
  const elements = parsePage(readPublic(name));
  const byId = id => {
    const element = elements.find(candidate => attr(candidate, 'id') === id);
    assert.ok(element, `${name} has an element with id ${id}`);
    return element;
  };
  return { elements, byId };
}

const INDEX = page('index.html');
const LOGIN = page('login.html');

function headOrder(elements) {
  return elements
    .filter(element => ['script', 'link'].includes(element.name))
    .filter(element => element.name === 'script' || attr(element, 'rel') === 'stylesheet')
    .map(element => attr(element, 'src') ?? attr(element, 'href'));
}

describe('Feature: scripts and stylesheets load in a fixed order', () => {
  it('Scenario: Given login.html when its head is read then the SDK precedes its users', () => {
    const order = headOrder(LOGIN.elements);
    assert.deepEqual(order, [
      '/login.css',
      '/vendor/auth0-spa-js.js',
      '/auth0-client.js',
      '/login.js',
    ]);
  });

  it('Scenario: Given index.html when its head is read then the stylesheets keep their cascade order and come before every script', () => {
    // Later stylesheets win ties in the cascade; a deferred script waits for the sheets above it.
    const order = headOrder(INDEX.elements);
    const stylesheets = order.filter(url => url.endsWith('.css'));
    assert.deepEqual(stylesheets, ['/styles.css', '/login.css', '/platform.css', '/controls.css']);
    assert.deepEqual(order.slice(0, stylesheets.length), stylesheets);
  });

  it('Scenario: Given index.html when its head comments are read then none holds < or id=, which the regex-based pins would read as a tag or an id', () => {
    const head = readPublic('index.html').split('</head>')[0];
    const comments = [...head.matchAll(/<!--([\s\S]*?)-->/g)].map(match => match[1]);
    assert.ok(comments.length >= 6, `head comments: ${comments.length}`);
    for (const comment of comments) {
      assert.doesNotMatch(comment, /<|id=|--/, comment);
    }
  });

  it('Scenario: Given index.html when its head is read then the scripts keep their order', () => {
    // desktop-start.js covers the desktop's page before it is drawn; anywhere else it does nothing.
    // Deferred scripts run in document order. launch-secret.js is the first of them, so a launch
    // link's one-time token leaves the address bar before any other script reads it. The Operations
    // scripts (operations-shared.js to operations.js) follow the kernel, poller-pager.js and
    // app.js, and precede review-source.js and two-shell.js, which read window.ThreatlintSources.
    assert.deepEqual(
      headOrder(INDEX.elements).filter(url => url.endsWith('.js')),
      [
        '/desktop-start.js',
        '/launch-secret.js',
        '/auth0-client.js',
        '/web-profile.js',
        '/role-controls.js',
        '/vendor/marked.js',
        '/vendor/purify.js',
        '/ui-kernel.js',
        '/fpreview-run.js',
        '/fpreview-pending.js',
        '/scanner-run.js',
        '/activity-log.js',
        '/poller-pager.js',
        '/platform-controls.js',
        '/organization-decisions.js',
        '/workbench-integration-settings.js',
        '/workbench-false-positives.js',
        '/workbench-reports.js',
        '/workbench-review-sets.js',
        '/workbench-custom-workflows.js',
        '/app.js',
        '/operations-shared.js',
        '/sources-page.js',
        '/runtime-request.js',
        '/runtime-scan.js',
        '/operations.js',
        '/review-source.js',
        '/management-access.js',
        '/management-members.js',
        '/management-organization.js',
        '/management-github-access.js',
        '/management-connections.js',
        '/management-integrations.js',
        '/management-tickets.js',
        '/management-pull-requests.js',
        '/management.js',
        '/aws-sign-in.js',
        '/codex-login.js',
        '/shared-library.js',
        '/shared-organizations.js',
        '/scan-import.js',
        '/charts.js',
        '/insights.js',
        '/chat.js',
        '/sidekick.js',
        '/scanners.js',
        '/design-inputs.js',
        '/security-platform.js',
        '/two-shell.js',
        '/finding-intelligence.js',
        '/unified-workflows.js',
        '/specialist-workflows.js',
      ],
    );
  });

  for (const name of ['index.html', 'login.html', 'api-explorer.html']) {
    it(`Scenario: Given ${name} when its scripts are read then each is an empty, deferred (all but desktop-start.js), not async tag loading a root-relative same-origin file`, () => {
      const scripts = page(name).elements.filter(element => element.name === 'script');
      assert.ok(scripts.length > 0);
      for (const script of scripts) {
        const src = attr(script, 'src');
        assert.match(src ?? '', /^\/(?![/\\])[\w./-]+\.js$/, `${src} is a same-origin file`);
        assert.equal(script.text.trim(), '', `${src} has no inline body`);
        assert.equal(has(script, 'defer'), src !== '/desktop-start.js', `${src} is deferred`);
        assert.equal(has(script, 'async'), false, `${src} is not async`);
        assert.equal(attr(script, 'type'), undefined, `${src} is a classic script`);
      }
    });
  }
});

describe('Feature: the login page only references assets it can load before sign-in', () => {
  it('Scenario: Given login.html when its URLs are read then all are root-relative', () => {
    const urls = LOGIN.elements.flatMap(element =>
      ['src', 'href'].filter(name => has(element, name)).map(name => attr(element, name)),
    );
    // The same bytes are served at /, /login and /c/<slug>/login, so a relative URL would break.
    assert.deepEqual(urls, [
      '/mark.svg',
      '/login.css',
      '/vendor/auth0-spa-js.js',
      '/auth0-client.js',
      '/login.js',
      '/login',
      '/mark.svg',
      '/login?workspace=personal',
    ]);
    for (const url of urls) assert.match(url, /^\/(?![/\\])/, url);
  });
});

const CREDENTIAL_FIELDS = [
  ['ensemble second provider key', 'second', 'off', 'memory only; optional when configured'],
  ['ensemble third provider key', 'third', 'off', 'memory only'],
  ['scm-token', null, 'off', 'session memory only'],
  ['api-key', null, 'off', 'session only'],
  ['snow-client-secret', null, 'new-password', 'Leave it blank to keep the saved secret'],
  ['semgrep-token', null, 'new-password', 'Leave it blank to keep the saved token'],
  ['dojo-token', null, 'new-password', 'Leave it blank to keep the saved token'],
  ['sonar-token', null, 'new-password', 'Leave it blank to keep the saved token'],
  ['management-connection-token', null, 'new-password', 'never returned to this page'],
];

function credentialElement([name, participant]) {
  if (!participant) return INDEX.byId(name);
  return INDEX.elements.find(
    element =>
      attr(element, 'data-field') === 'key' &&
      ancestors(element).some(node => attr(node, 'data-participant') === participant),
  );
}

/** The words a user reads about the field: its label, or the note that follows it. */
function credentialWording(input) {
  const id = attr(input, 'id');
  const wording = [];
  const enclosing = ancestors(input).find(node => node.name === 'label');
  if (enclosing) wording.push(text(enclosing));
  const label = INDEX.elements.find(
    element => element.name === 'label' && attr(element, 'for') === id,
  );
  if (id && label) wording.push(text(label));
  const after = INDEX.elements.slice(INDEX.elements.indexOf(input) + 1);
  const note = after.find(element => classes(element).includes('field-note'));
  if (note) wording.push(text(note));
  return wording.join(' | ');
}

describe('Feature: credential fields are masked and say how long they are kept', () => {
  it('Scenario: Given index.html when password inputs are listed then they are exactly nine', () => {
    const passwords = INDEX.elements.filter(element => attr(element, 'type') === 'password');
    const expected = CREDENTIAL_FIELDS.map(credentialElement);
    assert.equal(passwords.length, expected.length);
    assert.deepEqual(new Set(passwords), new Set(expected));
  });

  for (const field of CREDENTIAL_FIELDS) {
    const [name, , autocomplete, wording] = field;
    it(`Scenario: Given ${name} when read then it is masked, empty and says "${wording}"`, () => {
      const input = credentialElement(field);
      assert.ok(input, `${name} exists in static markup`);
      assert.equal(attr(input, 'type'), 'password');
      assert.equal(attr(input, 'autocomplete'), autocomplete);
      assert.equal(has(input, 'value'), false, 'no secret is pre-filled');
      assert.ok(credentialWording(input).includes(wording), credentialWording(input));
    });
  }

  it('Scenario: Given the sign-in page when read then it has no password field at all', () => {
    assert.equal(
      LOGIN.elements.some(element => attr(element, 'type') === 'password'),
      false,
    );
  });
});

describe('Feature: risky options ship off and consent ships unchecked', () => {
  const UNCHECKED = [
    'security-auto-fix',
    'runtime-authorized',
    'runtime-allow-private',
    'ensemble-enabled',
    'ensemble-third-enabled',
    'ensemble-consent',
  ];
  for (const id of UNCHECKED) {
    it(`Scenario: Given #${id} as shipped when read then it is an unchecked checkbox`, () => {
      const box = INDEX.byId(id);
      assert.equal(attr(box, 'type'), 'checkbox');
      assert.equal(has(box, 'checked'), false);
    });
  }

  it('Scenario: Given each ensemble participant when read then its consent is unchecked', () => {
    const boxes = INDEX.elements.filter(element => attr(element, 'data-field') === 'consent');
    const owners = boxes.map(box => ancestors(box).find(node => has(node, 'data-participant')));
    assert.deepEqual(
      owners.map(owner => attr(owner, 'data-participant')),
      ['second', 'third'],
    );
    for (const box of boxes) assert.equal(has(box, 'checked'), false);
  });

  it('Scenario: Given the runtime authorization box when read then the form requires it', () => {
    assert.equal(has(INDEX.byId('runtime-authorized'), 'required'), true);
    assert.equal(has(INDEX.byId('runtime-allow-private'), 'required'), false);
  });

  it('Scenario: Given auto-fix and orchestration when read then both are advanced-only', () => {
    const autoFix = ancestors(INDEX.byId('security-auto-fix'));
    const advancedDetails = node =>
      node.name === 'details' && classes(node).includes('advanced-only');
    assert.ok(autoFix.some(advancedDetails));
    for (const id of ['orchestration-options', 'chain-builder']) {
      assert.ok(classes(INDEX.byId(id)).includes('advanced-only'), id);
    }
    const ensemble = ancestors(INDEX.byId('ensemble-enabled'));
    assert.ok(ensemble.includes(INDEX.byId('orchestration-options')));
  });

  it('Scenario: Given the Workbench body when read then a script picks the experience', () => {
    // platform-controls.js sets body[data-experience]; static markup choosing one would show
    // advanced controls (or hide guided ones) before the saved preference is known.
    const body = INDEX.elements.find(element => element.name === 'body');
    assert.equal(has(body, 'data-experience'), false);
    // A source pin: platform-controls.js belongs to another unit, so its assignment is read here.
    assert.match(readPublic('platform-controls.js'), /body\.dataset\.experience = mode\.value/);
  });

  it('Scenario: Given consent and secret ids when the DOM helper reads them then all show', () => {
    // UI unit tests build their fake DOM from static ids; markup moved into script escapes it.
    const ids = new Set(idsFromIndexHtml().map(entry => entry.id));
    const credentials = CREDENTIAL_FIELDS.filter(([, participant]) => !participant);
    for (const id of [...UNCHECKED, ...credentials.map(([name]) => name)]) {
      assert.ok(ids.has(id), id);
    }
  });
});

describe('Feature: links that open a new tab cannot reach back into the Workbench', () => {
  it('Scenario: Given the Codex sign-in link when read then it is noopener noreferrer with no static href', () => {
    const link = INDEX.byId('codex-verification-url');
    assert.equal(attr(link, 'target'), '_blank');
    assert.deepEqual(attr(link, 'rel').split(/\s+/).sort(), ['noopener', 'noreferrer']);
    assert.equal(has(link, 'href'), false, 'the address is filled in at run time only');
  });

  it('Scenario: Given the GitHub sign-in link of npm start when read then it is noopener noreferrer with no static href', () => {
    // shared-library.js fills in the one-time local start link, and only a link of that shape.
    const link = INDEX.byId('github-sign-in-open');
    assert.equal(attr(link, 'target'), '_blank');
    assert.deepEqual(attr(link, 'rel').split(/\s+/).sort(), ['noopener', 'noreferrer']);
    assert.equal(has(link, 'href'), false, 'the address is filled in at run time only');
  });

  it('Scenario: Given every new-tab link when read then each one is same-origin media or the latest desktop release', () => {
    const blank = INDEX.elements.filter(element => attr(element, 'target') === '_blank');
    const filledInLater = new Set(
      ['codex-verification-url', 'github-sign-in-open'].map(id => INDEX.byId(id)),
    );
    const hrefs = blank.filter(link => !filledInLater.has(link)).map(link => attr(link, 'href'));
    assert.deepEqual(hrefs, [
      '/media/platform/security-scanner.png',
      '/media/platform/security-fix-review.png',
      '/media/platform/repository-risk.png',
      'https://github.com/Threatlint/threatlint/releases/tag/desktop-latest',
    ]);
    for (const link of blank) assert.ok(attr(link, 'rel').split(/\s+/).includes('noopener'));
  });
});

function viewSections() {
  const isView = element => element.name === 'section' && classes(element).includes('view');
  return INDEX.elements.filter(isView);
}

function appTitles() {
  const source = readPublic('app.js');
  const map = source.match(/const titles = \{([^}]*)\}/);
  assert.ok(map, 'app.js still declares the titles map showView consults');
  return [...map[1].matchAll(/'?([\w-]+)'?\s*:\s*'/g)].map(match => match[1]);
}

describe('Feature: only the default view is visible when the page loads', () => {
  it('Scenario: Given every view section when read then only view-workbench is shown', () => {
    const shown = viewSections().filter(view => !has(view, 'hidden'));
    assert.deepEqual(
      shown.map(view => attr(view, 'id')),
      ['view-workbench'],
    );
    assert.ok(classes(shown[0]).includes('active'));
    assert.equal(viewSections().length, 31);
  });

  it('Scenario: Given every dialog when read then none is open', () => {
    const dialogs = INDEX.elements.filter(element => element.name === 'dialog');
    // 18 with the desktop's login page, the GitHub sign-in's welcome, waiting and confirmation
    // dialogs, the one of the organizations and the history of an organization's connection.
    assert.equal(dialogs.length, 18);
    for (const dialog of dialogs) assert.equal(has(dialog, 'open'), false, attr(dialog, 'id'));
  });

  it('Scenario: Given the synthetic demo banner when read then it is hidden and labelled', () => {
    const banner = INDEX.byId('runtime-demo-banner');
    assert.equal(has(banner, 'hidden'), true);
    assert.match(text(banner), /^SYNTHETIC DEMONSTRATION \/ NOT A SCAN/);
    assert.match(text(banner), /No target was contacted\./);
    const button = INDEX.byId('runtime-demo');
    // Each phrase on its own, so reflowing the markup between the two elements changes nothing.
    assert.match(text(button), /^Load demonstration\b/);
    const notes = INDEX.elements.filter(
      element => element.parent === button.parent && element !== button,
    );
    assert.deepEqual(notes.map(text), ['Clearly labelled synthetic data · no target contacted']);
    assert.equal(
      text(INDEX.byId('runtime-target-summary')),
      'No target contacted. No execution ' + 'evidence yet.',
    );
  });

  // The scan import result has no download links: its report is downloaded from the Report
  // library on the Findings page (pinned in ui-operations-satellites-invariants).
  const EXPORTS = ['runtime-export-json', 'runtime-export-md', 'runtime-export-html'];
  for (const id of EXPORTS) {
    it(`Scenario: Given #${id} before any data when read then it is a disabled link`, () => {
      const link = INDEX.byId(id);
      assert.equal(link.name, 'a');
      assert.equal(attr(link, 'aria-disabled'), 'true');
      // Without an href the anchor goes nowhere; scripts add one when there is data.
      assert.equal(has(link, 'href'), false);
    });
  }
});

describe('Feature: every navigation target names a registered view', () => {
  it('Scenario: Given the titles map when compared with sections then they match', () => {
    const sections = viewSections().map(view => attr(view, 'id').replace(/^view-/, ''));
    assert.deepEqual([...appTitles()].sort(), [...sections].sort());
  });

  it('Scenario: Given data-view and data-go-view when read then each target has a view', () => {
    const titles = new Set(appTitles());
    const targets = INDEX.elements.flatMap(element =>
      ['data-view', 'data-go-view']
        .filter(name => has(element, name))
        .map(name => attr(element, name)),
    );
    assert.ok(targets.length >= 40);
    for (const target of targets) {
      assert.ok(titles.has(target), `${target} is in app.js titles`);
      INDEX.byId(`view-${target}`);
    }
  });

  it('Scenario: Given the Sidekick views when read then each has a renderer and a body', () => {
    const sidekick = readPublic('sidekick.js');
    const render = sidekick.match(/const RENDER = \{([^}]*)\}/);
    assert.ok(render, 'sidekick.js still declares its RENDER map');
    const rendered = [...render[1].matchAll(/'(sk-[\w-]+)'\s*:/g)].map(match => match[1]);
    const views = appTitles().filter(name => name.startsWith('sk-'));
    assert.equal(views.length, 10);
    assert.deepEqual([...rendered].sort(), [...views].sort());
    for (const view of views) {
      const body = INDEX.byId(`${view}-body`);
      assert.ok(ancestors(body).includes(INDEX.byId(`view-${view}`)), `${view}-body is inside`);
    }
  });

  it('Scenario: Given the view links when read then only the static markup has them', () => {
    // app.js binds [data-go-view] once at start-up, so a card built later by a script would be
    // dead. The binding and the hash start-up are driven in ui-markup-styles-runtime-invariants.
    for (const name of fs.readdirSync(PUBLIC).filter(file => file.endsWith('.js'))) {
      if (name === 'app.js') continue;
      const source = readPublic(name);
      assert.doesNotMatch(source, /dataset\.goView\s*=|'data-go-view'/, `${name} builds no cards`);
    }
  });
});

describe('Feature: static text that scripts read or overwrite keeps its shape', () => {
  // The start tag of the element with this id and what follows it, up to the first tag or text.
  function contentAfter(html, id) {
    const match = new RegExp(`<[a-z]+\\b[^>]*\\bid="${id}"[^>]*>(\\s*)(.)`).exec(html);
    assert.ok(match, `index.html has an element with id ${id}`);
    return match[2];
  }

  it('Scenario: Given #api-key-label and #onboarding-repo-description when their content is read then it starts with text, which app.js and web-profile.js overwrite through firstChild', () => {
    const html = readPublic('index.html');
    for (const id of ['api-key-label', 'onboarding-repo-description']) {
      assert.notEqual(contentAfter(html, id), '<', `${id} starts with text, not an element`);
    }
    assert.match(readPublic('app.js'), /\$\('api-key-label'\)\.firstChild\.textContent =/);
    assert.match(readPublic('web-profile.js'), /repoDescription\.firstChild\.textContent =/);
  });

  it('Scenario: Given every option in index.html when its text is read then it has no leading or trailing whitespace and no line break, because app.js shows option.textContent', () => {
    const options = INDEX.elements.filter(element => element.name === 'option');
    assert.ok(options.length >= 20, `options: ${options.length}`);
    for (const option of options) {
      assert.equal(option.text, option.text.trim(), `option ${attr(option, 'value')}`);
      assert.doesNotMatch(option.text, /\n/, `option ${attr(option, 'value')}`);
    }
  });

  it('Scenario: Given the review scanner containers when read then .scanner-review[data-scanner-tool=dojo] and [=sonar] each exist exactly once', () => {
    for (const tool of ['dojo', 'sonar']) {
      const found = INDEX.elements.filter(
        element =>
          classes(element).includes('scanner-review') &&
          attr(element, 'data-scanner-tool') === tool,
      );
      assert.equal(found.length, 1, tool);
    }
  });
});

describe('Feature: navigation buttons and their icons', () => {
  const navIcons = () => INDEX.elements.filter(element => classes(element).includes('nav-icon'));
  const navItems = () =>
    INDEX.elements.filter(
      element => classes(element).includes('nav-item') && has(element, 'data-view'),
    );

  it('Scenario: Given the sidebar when the nav icons are read then every one is aria-hidden, so a button is announced by its label alone', () => {
    assert.equal(navIcons().length, 15);
    for (const icon of navIcons()) {
      assert.equal(attr(icon, 'aria-hidden'), 'true', attr(icon.parent, 'data-view'));
    }
  });

  it('Scenario: Given the sidebar when the nav buttons are read then every one controls the view it opens, and that view exists', () => {
    assert.equal(navItems().length, 15);
    for (const item of navItems()) {
      assert.equal(attr(item, 'aria-controls'), `view-${attr(item, 'data-view')}`);
      INDEX.byId(attr(item, 'aria-controls'));
    }
  });
});
