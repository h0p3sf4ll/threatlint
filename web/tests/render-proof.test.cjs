'use strict';

// The rendering proof's pieces that need no browser: revisions, routing, fixtures, comparison,
// mutations and options. The browser half is proven by npm run render:check (its self-test).

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const site = require('./helpers/render-proof/site.cjs');
const capture = require('./helpers/render-proof/capture.cjs');
const compare = require('./helpers/render-proof/compare.cjs');
const fixtures = require('./helpers/render-proof/fixtures.cjs');
const mutations = require('./helpers/render-proof/mutations.cjs');
const pages = require('./helpers/render-proof/pages.cjs');
const {
  parseArgs,
  readingAllowList,
  browserExecutable,
  browserAllowance,
  withBrowser,
  endByHandle,
  headRevision,
  deadlineFor,
  deadlineLabel,
} = require('./helpers/render-proof/cli.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { git } = require('./helpers/test-git.cjs');

const ORIGIN = site.ORIGIN;

function temporary(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function write(root, files) {
  for (const [name, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), body);
  }
}

const PNG_BYTES = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff]);

function sampleSite(
  profile = 'local',
  table = fixtures.forProfile(profile === 'login' ? 'login' : profile),
) {
  const files = new Map([
    ['index.html', Buffer.from('<!doctype html><title>index</title>')],
    ['login.html', Buffer.from('<!doctype html><title>login</title>')],
    ['styles.css', Buffer.from('body{color:red}')],
  ]);
  const vendor = new Map(Object.keys(site.VENDOR).map(url => [url, Buffer.from(`// ${url}`)]));
  return site.createSite({ files, vendor, fixtures: table, profile, csp: "default-src 'self'" });
}

describe('Feature: the rendering proof reads a baseline only from an explicit commit or folder', () => {
  it('Scenario: Given a throwaway repository with two commits when the first is read then its files are the bytes git stored and a file added later is absent', t => {
    const repo = temporary(t, 'render-proof-repo-');
    git(repo, ['init', '-q']);
    git(repo, ['config', 'core.autocrlf', 'false']);
    write(repo, {
      'web/public/index.html': '<!doctype html>\n<p>one</p>\n',
      'web/public/media/shot.png': PNG_BYTES,
      'outside.txt': 'not part of web/public\n',
    });
    git(repo, ['add', '--all']);
    git(repo, ['commit', '-q', '-m', 'first']);
    const first = git(repo, ['rev-parse', 'HEAD']).trim();
    write(repo, { 'web/public/later.js': "'use strict';\n" });
    git(repo, ['add', '--all']);
    git(repo, ['commit', '-q', '-m', 'second']);

    const revision = site.readRevision({ rev: first, root: repo });

    assert.equal(revision.label, first);
    assert.deepEqual([...revision.files.keys()].sort(), ['index.html', 'media/shot.png']);
    assert.equal(revision.files.get('index.html').toString(), '<!doctype html>\n<p>one</p>\n');
    assert.deepEqual(revision.files.get('media/shot.png'), PNG_BYTES);
    const later = site.readRevision({ rev: 'HEAD', root: repo });
    assert.ok(later.files.has('later.js'));
  });

  it('Scenario: Given a commit the repository does not have (a shallow checkout) when it is read then the proof stops with a message that says the baseline cannot be read', t => {
    const repo = temporary(t, 'render-proof-repo-');
    git(repo, ['init', '-q']);
    write(repo, { 'web/public/index.html': 'x' });
    git(repo, ['add', '--all']);
    git(repo, ['commit', '-q', '-m', 'only']);

    assert.throws(
      () => site.readRevision({ rev: 'HEAD~1', root: repo }),
      error =>
        error instanceof site.RevisionUnreadable &&
        /The baseline commit 'HEAD~1' cannot be read: git does not have it here/.test(
          error.message,
        ),
    );
  });

  it('Scenario: Given a stand-in git that refuses the checkout for its ownership when a commit is read then the error says the proof runs git without the global configuration and names --base-dir and --head-dir, and another git failure keeps its message', () => {
    const failing = stderr => () => {
      const error = new Error('Command failed: git rev-parse');
      error.stderr = Buffer.from(stderr);
      throw error;
    };
    const ownership = failing(
      "fatal: detected dubious ownership in repository at '/srv/repo'\n" +
        'To add an exception for this directory, call:\n' +
        '    git config --global --add safe.directory /srv/repo\n',
    );
    assert.throws(
      () => site.readRevision({ rev: 'abc123', root: '/srv/repo', git: ownership }),
      error =>
        error instanceof site.RevisionUnreadable &&
        error.message.startsWith("The baseline commit 'abc123' cannot be read: git refuses") &&
        /runs git without your global git configuration/.test(error.message) &&
        /safe\.directory/.test(error.message) &&
        /--base-dir/.test(error.message) &&
        /--head-dir/.test(error.message),
    );
    const missing = failing('fatal: Needed a single revision\n');
    assert.throws(
      () => site.readRevision({ rev: 'HEAD~1', root: '/srv/repo', git: missing }),
      /The baseline commit 'HEAD~1' cannot be read: git does not have it here/,
    );
  });

  it('Scenario: Given a folder when it is read then every file is read, and a missing folder or one without index.html is refused by name', t => {
    const folder = temporary(t, 'render-proof-folder-');
    write(folder, { 'index.html': 'i', 'media/a.png': PNG_BYTES });
    assert.deepEqual([...site.readRevision({ folder }).files.keys()].sort(), [
      'index.html',
      'media/a.png',
    ]);

    const missing = path.join(folder, 'missing');
    assert.throws(
      () => site.readRevision({ folder: missing }),
      /The baseline folder .*missing cannot be read: ENOENT/,
    );
    const empty = temporary(t, 'render-proof-empty-');
    assert.throws(() => site.readRevision({ folder: empty }), /it has no index\.html/);
    assert.throws(() => site.readRevision({}), /exactly one of folder or rev/);
    assert.throws(() => site.readRevision({ folder, rev: 'HEAD' }), /exactly one of folder or rev/);
  });
});

describe('Feature: the rendering proof answers each request the way the servers route it', () => {
  it('Scenario: Given a revision when GET /styles.css then its bytes are answered with the CSP, nosniff and text/css', () => {
    const answer = sampleSite().answer({ method: 'GET', url: `${ORIGIN}/styles.css` });
    assert.equal(answer.status, 200);
    assert.equal(answer.body.toString(), 'body{color:red}');
    assert.equal(answer.headers['content-type'], 'text/css; charset=utf-8');
    assert.equal(answer.headers['content-security-policy'], "default-src 'self'");
    assert.equal(answer.headers['x-content-type-options'], 'nosniff');
  });

  it('Scenario: Given no fixture for GET /api/unknown when it is requested then it answers 404 Unknown API route and lists the path as unrouted', () => {
    const routes = sampleSite();
    const answer = routes.answer({ method: 'GET', url: `${ORIGIN}/api/unknown?x=1` });
    assert.equal(answer.status, 404);
    assert.deepEqual(JSON.parse(answer.body), { error: 'Unknown API route' });
    assert.deepEqual(routes.unrouted, ['GET /api/unknown']);
    const config = routes.answer({ method: 'GET', url: `${ORIGIN}/api/config` });
    assert.equal(JSON.parse(config.body).build.commit, 'render-proof');
  });

  it('Scenario: Given the local server when a client route, /login or /auth/session is requested then index.html is answered, as the single-page fallback does', () => {
    const routes = sampleSite();
    for (const url of ['/', '/some/client/route', '/login', '/auth/session']) {
      const answer = routes.answer({ method: 'GET', url: `${ORIGIN}${url}` });
      assert.equal(answer.body.toString(), '<!doctype html><title>index</title>', url);
      assert.equal(answer.headers['content-type'], 'text/html; charset=utf-8', url);
    }
    assert.equal(
      routes.answer({ method: 'GET', url: `${ORIGIN}/vendor/marked.js` }).body.toString(),
      '// /vendor/marked.js',
    );
  });

  it('Scenario: Given a script or stylesheet the revision does not have when it is requested then index.html is answered, as server.js does, and the request is listed as missing, while a client route is not', () => {
    const routes = sampleSite();
    for (const url of ['/poller-pager.js', '/gone.css?v=1', '/some/client/route', '/styles.css']) {
      routes.answer({ method: 'GET', url: `${ORIGIN}${url}` });
    }
    const answer = routes.answer({ method: 'GET', url: `${ORIGIN}/poller-pager.js` });
    assert.equal(answer.body.toString(), '<!doctype html><title>index</title>');
    assert.deepEqual(routes.missing, [
      'GET /poller-pager.js',
      'GET /gone.css',
      'GET /poller-pager.js',
    ]);
    const login = sampleSite('login');
    login.answer({ method: 'GET', url: `${ORIGIN}/login.js` });
    assert.deepEqual(login.missing, ['GET /login.js']);
  });

  it('Scenario: Given the signed-out gateway when /, /login or /c/<slug> is requested then login.html is answered and /auth/session answers 401', () => {
    const routes = sampleSite('login');
    for (const url of ['/', '/login', '/c/proof-co', '/c/proof-co/login']) {
      assert.equal(
        routes.answer({ method: 'GET', url: `${ORIGIN}${url}` }).body.toString(),
        '<!doctype html><title>login</title>',
        url,
      );
    }
    assert.equal(routes.answer({ method: 'GET', url: `${ORIGIN}/auth/session` }).status, 401);
    assert.equal(
      routes.answer({ method: 'GET', url: `${ORIGIN}/vendor/auth0-spa-js.js` }).body.toString(),
      '// /vendor/auth0-spa-js.js',
    );
  });

  it('Scenario: Given the hosted gateway when /auth/session and / are requested then the signed-in session and the Workbench page are answered', () => {
    const routes = sampleSite('hosted');
    const session = JSON.parse(
      routes.answer({ method: 'GET', url: `${ORIGIN}/auth/session` }).body,
    );
    assert.equal(session.web, true);
    assert.match(session.user.displayName, /<script id="proof-script">/);
    assert.equal(
      routes.answer({ method: 'GET', url: `${ORIGIN}/` }).body.toString(),
      '<!doctype html><title>index</title>',
    );
  });

  it('Scenario: Given a request to another origin when it is answered then it is aborted and listed as foreign', () => {
    const routes = sampleSite();
    assert.deepEqual(routes.answer({ method: 'GET', url: 'https://cdn.example/x.js' }), {
      abort: 'blockedbyclient',
    });
    assert.deepEqual(routes.foreign, ['GET https://cdn.example/x.js']);
  });

  it('Scenario: Given the two servers when their CSPs are read then the Workbench one comes from lib/http.cjs and the gateway one names only the stand-in tenant', () => {
    const workbench = site.workbenchCsp();
    assert.match(workbench, /^default-src 'self'; script-src 'self'; style-src 'self';/);
    const gateway = site.gatewayCsp();
    assert.match(gateway, /frame-src https:\/\/tenant\.render-proof\.test;/);
    assert.doesNotMatch(gateway, /\$\{/);
    assert.throws(() => site.gatewayCsp('const other = 1;'), /no longer builds its CSP/);
  });
});

describe('Feature: the proof fixtures answer only the profiles they know', () => {
  it('Scenario: Given every profile a page names when its fixtures are read then each is known, and an unknown or misspelt name throws and lists the known ones', () => {
    const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
    for (const page of pages.allPages(html)) {
      assert.ok(fixtures.FIXTURE_PROFILES.includes(page.fixtures), page.name);
      assert.ok(fixtures.forProfile(page.fixtures).api['GET /api/config'], page.name);
    }
    for (const name of ['hostd', 'Local', '', undefined]) {
      assert.throws(
        () => fixtures.forProfile(name),
        /unknown fixture profile .*; profiles are: local, desktop, hosted, login, login-company, login-chooser, local-findings/,
      );
    }
  });
});

describe('Feature: the proof fixtures answer what the pages load from the Python CLI', () => {
  it('Scenario: Given every profile when its fixtures are read then the Sidekick history is answered as an empty history (an actions list, a run count and no oldest entry), so #sk-actions renders the history instead of a failed load', () => {
    for (const profile of fixtures.FIXTURE_PROFILES) {
      const answer = fixtures.forProfile(profile).api['GET /api/sidekick/actions'];
      assert.deepEqual(Object.keys(answer).sort(), ['actions', 'stats'], profile);
      assert.deepEqual(answer.actions, [], profile);
      assert.deepEqual(answer.stats, { runs: 0, oldest: null }, profile);
    }
    assert.equal(Object.hasOwn(fixtures.API, 'GET /api/sidekick/actions'), false);
  });
});

describe('Feature: the proof fixtures keep the shape of the offline harness answers', () => {
  const keys = value =>
    Array.isArray(value) ? keys(value[0] ?? {}) : Object.keys(value ?? {}).sort();

  it('Scenario: Given the offline harness Workbench when each fixture route is requested then the answers have the same keys as the fixtures', async t => {
    const harness = await startWorkbench(t, {
      integrations: { semgrepEngineStatus: async () => fixtures.API['GET /api/semgrep/engine'] },
    });
    const checked = [];
    for (const [route, fixture] of Object.entries(fixtures.API)) {
      const [, url] = route.split(' ');
      const { status, body } = await harness.api(url);
      assert.equal(status, 200, url);
      if (url === '/api/help') {
        assert.deepEqual(keys(fixture.topics), keys(body.topics), url);
      } else if (Array.isArray(fixture) && fixture.length === 0) {
        assert.ok(Array.isArray(body), url);
      } else {
        assert.deepEqual(keys(fixture), keys(body), url);
      }
      checked.push(url);
    }
    assert.ok(checked.includes('/api/config') && checked.includes('/api/agents'));
  });
});

function report(key, overrides = {}) {
  return {
    key,
    assets: { scripts: ['/app.js'], stylesheets: ['http://x/styles.css'] },
    tree: ['html', [], {}, [['body', [], {}, [' ', ['p', [], {}, ['hello']], ' ']]]],
    text: 'hello',
    styles: {
      body: { box: [0, 0, 10, 10], self: { color: 'red', '--sans': 'A,B' }, before: {}, after: {} },
    },
    requests: ['GET /', 'GET /app.js'],
    socket: [],
    pageErrors: [],
    consoleErrors: [],
    missing: [],
    screenshot: 'aa',
    violations: [],
    foreign: [],
    injections: { found: [], shownAsText: [] },
    running: 0,
    ...overrides,
  };
}

describe('Feature: the rendering proof compares two revisions section by section', () => {
  it('Scenario: Given two identical reports when they are compared then they are the same', () => {
    assert.deepEqual(compare.compareReports([report('a')], [report('a')]), {
      same: true,
      differences: [],
    });
  });

  it('Scenario: Given head with one more script when allowAssets names it then assets, requests and the tree pass, and without it each is listed', () => {
    const head = report('a', {
      assets: { scripts: ['/app.js', '/x.js'], stylesheets: ['http://x/styles.css'] },
      requests: ['GET /', 'GET /app.js', 'GET /x.js'],
      tree: [
        'html',
        [],
        {},
        [
          [
            'body',
            [],
            {},
            [' ', ['p', [], {}, ['hello']], ' ', ['script', [['src', '/x.js']], {}, []], ' '],
          ],
        ],
      ],
    });
    assert.equal(
      compare.compareReports([report('a')], [head], { allowAssets: ['+/x.js'] }).same,
      true,
    );
    const sections = compare
      .compareReports([report('a')], [head])
      .differences.map(entry => entry.section);
    assert.deepEqual(sections, ['assets', 'requests', 'dom']);
    assert.throws(() => compare.parseAllowAssets(['x.js']), /look like \+\/new\.js/);
  });

  it('Scenario: Given the same tree when only the text, one box and the pixels change then exactly those sections are listed', () => {
    const changed = report('a', {
      text: 'hello!',
      screenshot: 'bb',
      styles: {
        body: {
          box: [0, 0, 10, 11],
          self: { color: 'red', '--sans': 'A,B' },
          before: {},
          after: {},
        },
      },
    });
    const sections = compare
      .compareReports([report('a')], [changed])
      .differences.map(entry => entry.section);
    assert.deepEqual(sections, ['text', 'styles', 'screenshot']);
  });

  it('Scenario: Given a custom property that differs only in spacing then it passes, while the same spacing in a standard property is listed', () => {
    const spaced = report('a', {
      styles: {
        body: {
          box: [0, 0, 10, 10],
          self: { color: 'red', '--sans': 'A, B' },
          before: {},
          after: {},
        },
      },
    });
    assert.equal(compare.compareReports([report('a')], [spaced]).same, true);
    const font = value => ({
      body: { box: [0, 0, 10, 10], self: { 'font-family': value }, before: {}, after: {} },
    });
    const differences = compare.styleDifferences(font('A,B'), font('A, B'));
    assert.deepEqual(
      differences.map(entry => entry.property),
      ['font-family'],
    );
  });

  it('Scenario: Given a token added to :root and one dropped when allowCustomProperties names them then the styles pass, and a changed value or an unnamed token is still listed', () => {
    const styled = self => ({ body: { box: [0, 0, 10, 10], self, before: {}, after: {} } });
    const base = report('a', { styles: styled({ color: 'red', '--old': '#111' }) });
    const head = report('a', { styles: styled({ color: 'red', '--tone': '#f5c2bb' }) });
    const allowCustomProperties = ['+--tone', '---old'];
    assert.equal(compare.compareReports([base], [head], { allowCustomProperties }).same, true);
    const listed = (left, right, options) =>
      compare
        .compareReports([left], [right], options)
        .differences.flatMap(entry => entry.detail.first.map(item => item.property));
    assert.deepEqual(listed(base, head), ['--old', '--tone']);
    // The allowance excuses presence on one side only: never a changed value or another property.
    const changed = report('a', { styles: styled({ color: 'red', '--old': '#222' }) });
    assert.deepEqual(listed(base, changed, { allowCustomProperties }), ['--old']);
    const recoloured = report('a', { styles: styled({ color: 'blue', '--tone': '#f5c2bb' }) });
    assert.deepEqual(listed(base, recoloured, { allowCustomProperties }), ['color']);
    assert.deepEqual(listed(head, base, { allowCustomProperties }), ['--tone', '--old']);
    assert.throws(
      () => compare.parseAllowCustomProperties(['tone']),
      /look like \+--new-token or ---old-token/,
    );
    assert.deepEqual(
      parseArgs(['--base', 'abc123', '--allow-custom-properties', '+--tone, ---old'])
        .allowCustomProperties,
      ['+--tone', '---old'],
    );
    assert.throws(
      () => parseArgs(['--check', '--allow-custom-properties', '--tone']),
      /look like \+--new-token/,
    );
  });

  it('Scenario: Given renders with a revealed pass when only the revealed tree or text differs then exactly those sections are listed, and renders without one compare as before', () => {
    const revealed = (tree, text) => report('a', { revealed: { tree, text } });
    const tree = ['html', [], {}, [['body', [], {}, [['p', [], {}, ['See docs']]]]]];
    const joined = ['html', [], {}, [['body', [], {}, [['p', [], {}, ['Seedocs']]]]]];
    assert.equal(
      compare.compareReports([revealed(tree, 'See docs')], [revealed(tree, 'See docs')]).same,
      true,
    );
    assert.deepEqual(
      compare
        .compareReports([revealed(tree, 'See docs')], [revealed(joined, 'Seedocs')])
        .differences.map(entry => entry.section),
      ['revealed dom', 'revealed text'],
    );
    assert.equal(compare.compareReports([report('a')], [report('a')]).same, true);
  });

  it('Scenario: Given a head with a declared class change and an undeclared id change in a later sibling, and two changed text lines, when compared then the dom section lists both differences and the text section both lines', () => {
    const page = (className, id, text) =>
      report('a', {
        tree: [
          'html',
          [],
          {},
          [
            [
              'body',
              [],
              {},
              [
                ['p', [['class', className]], {}, ['one']],
                ['div', [['id', id]], {}, ['two']],
              ],
            ],
          ],
        ],
        text,
      });
    const result = compare.compareReports(
      [page('lead', 'detail-footer', 'one\ntwo\nthree')],
      [page('lead moved', 'renamed', 'one!\ntwo\nthree!')],
    );
    const dom = result.differences.find(entry => entry.section === 'dom').detail;
    assert.deepEqual(dom, {
      count: 2,
      first: [
        {
          where: 'html > body[0] > p[0] attributes',
          base: [['class', 'lead']],
          head: [['class', 'lead moved']],
        },
        {
          where: 'html > body[0] > div[1] attributes',
          base: [['id', 'detail-footer']],
          head: [['id', 'renamed']],
        },
      ],
    });
    const text = result.differences.find(entry => entry.section === 'text').detail;
    assert.deepEqual(text, {
      count: 2,
      first: [
        { line: 1, base: 'one', head: 'one!' },
        { line: 3, base: 'three', head: 'three!' },
      ],
    });
  });

  it('Scenario: Given an element added among siblings, an extra request and a lost script when compared then each is one added or removed entry, and a changed sibling after the added element is still compared', () => {
    const list = items => report('a', { tree: ['html', [], {}, [['ul', [], {}, items]]] });
    const li = text => ['li', [], {}, [text]];
    const result = compare.compareReports(
      [
        list([li('a'), li('b'), li('c')]),
        report('b', {
          requests: ['GET /', 'GET /app.js'],
          assets: { scripts: ['/a.js', '/b.js'], stylesheets: [] },
        }),
      ],
      [
        list([li('a'), ['span', [['id', 'new']], {}, []], li('b'), li('c!')]),
        report('b', {
          requests: ['GET /', 'GET /api/x', 'GET /app.js'],
          assets: { scripts: ['/b.js'], stylesheets: [] },
        }),
      ],
    );
    const detail = section => result.differences.find(entry => entry.section === section).detail;
    assert.deepEqual(detail('dom').first, [
      { where: 'html > ul[0] > span[1 in head]', base: null, head: '<span#new>' },
      { where: 'html > ul[0] > li[2] > #text[0]', base: 'c', head: 'c!' },
    ]);
    assert.deepEqual(detail('requests'), {
      count: 1,
      first: [{ base: null, head: 'GET /api/x' }],
    });
    assert.deepEqual(detail('assets'), { count: 1, first: [{ base: '/a.js', head: null }] });
  });

  it('Scenario: Given more differences in one section than the proof lists when compared then it lists the first ones, counts them all and says how many more there are', () => {
    const lines = count => Array.from({ length: count }, (_, index) => `line ${index}`);
    const result = compare.compareReports(
      [report('a', { text: lines(30).join('\n') })],
      [
        report('a', {
          text: lines(30)
            .map(line => `${line}!`)
            .join('\n'),
        }),
      ],
    );
    const { detail } = result.differences[0];
    assert.equal(detail.count, 30);
    assert.equal(detail.first.length, compare.LISTED);
    assert.equal(detail.more, 30 - compare.LISTED);
    assert.deepEqual(detail.first[0], { line: 1, base: 'line 0', head: 'line 0!' });
  });

  it('Scenario: Given reports that list elements never laid out when they are gathered then each path is listed once, sorted', () => {
    assert.deepEqual(
      compare.notLaidOut([
        report('a', { notLaidOut: ['body > p:nth-child(2)', 'div#x'] }),
        report('b', { notLaidOut: ['div#x'] }),
        report('c'),
      ]),
      ['body > p:nth-child(2)', 'div#x'],
    );
  });

  it('Scenario: Given two revisions whose pages differ when their markup is compared then a block-boundary reformat is gaps only, an inline-run space is a difference, an unparsable page says why, and an unchanged page is left out', () => {
    const files = entries => new Map(Object.entries(entries).map(([k, v]) => [k, Buffer.from(v)]));
    const base = files({
      'index.html': '<html><head></head><body><div>a</div><div>b</div></body></html>',
      'login.html': '<p>same</p>',
    });
    const reformatted = files({
      'index.html': '<html>\n<head></head>\n<body>\n<div>a</div>\n<div>b</div>\n</body>\n</html>\n',
      'login.html': '<p>same</p>',
    });
    assert.deepEqual(compare.markupComparison(base, reformatted), {
      // after </html>; before, between and after head and body; the same around the two divs
      'index.html': { differences: [], sites: 7 },
    });
    const spaced = files({
      'index.html': '<html><head></head><body><div>a <b>b</b> </div><div>b</div></body></html>',
      'login.html': '<p>same',
    });
    const result = compare.markupComparison(base, spaced);
    assert.deepEqual(
      result['index.html'].differences.map(entry => entry.what),
      ['added'],
    );
    assert.equal(result['login.html'].differences[0].what, 'parse');
    assert.match(result['login.html'].differences[0].after, /<p> is never closed/);
  });

  it('Scenario: Given a render only one revision has when they are compared then it is listed as a render difference', () => {
    const result = compare.compareReports([report('a'), report('b')], [report('a')]);
    assert.deepEqual(result.differences, [{ key: 'b', section: 'render', detail: 'only in base' }]);
  });

  it('Scenario: Given renders with a CSP violation, a foreign request, kept markup, a request for a /proof- URL or a running animation then each is an invariant problem', () => {
    const problems = compare.invariantProblems([
      report('a', { violations: ['style-src (inline)'] }),
      report('b', { foreign: ['GET https://cdn.example/x.js'] }),
      report('c', { injections: { found: ['<img onerror>'], shownAsText: [] } }),
      report('d', { running: 1 }),
      report('e'),
      report('f', { injections: { found: [], shownAsText: [], ran: true } }),
      report('g', { requests: ['GET /', 'GET /proof-media/video.mp4', 'GET /api/proof'] }),
    ]);
    assert.deepEqual(
      problems.map(problem => [problem.key, problem.problem]),
      [
        ['a', 'Content-Security-Policy violation'],
        ['b', 'request left the origin'],
        ['c', 'untrusted markup rendered'],
        ['d', 'animation still running after settling'],
        ['f', 'untrusted script ran'],
        ['g', 'untrusted markup requested a URL'],
      ],
    );
    assert.deepEqual(problems.at(-1).detail, ['GET /proof-media/video.mp4']);
  });

  it('Scenario: Given renders with an uncaught page error, a script or stylesheet answered with the page instead, or a console error when their invariants are read then each is a problem named with its page, and a console message another check already reports (a failed resource, a CSP refusal) is not', () => {
    const refused =
      'Refused to apply inline style because it violates the following Content Security Policy directive: "style-src \'self\'".';
    const problems = compare.invariantProblems([
      report('local #sources @1280', {
        pageErrors: ["Cannot read properties of undefined (reading 'createPager')"],
      }),
      report('local #runtime @1280', { missing: ['GET /poller-pager.js'] }),
      report('hosted #workbench @1280', {
        consoleErrors: [
          'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
          refused,
          'Management did not start: ui-kernel.js did not load.',
        ],
      }),
      report('login signed out @1280', {
        consoleErrors: [
          'Failed to load resource: the server responded with a status of 404 (Not Found)',
        ],
      }),
    ]);
    assert.deepEqual(problems, [
      {
        key: 'local #sources @1280',
        problem: 'uncaught error in the page',
        detail: ["Cannot read properties of undefined (reading 'createPager')"],
      },
      {
        key: 'local #runtime @1280',
        problem: 'a script or stylesheet did not load (the page was answered instead)',
        detail: ['GET /poller-pager.js'],
      },
      {
        key: 'hosted #workbench @1280',
        problem: 'console error',
        detail: ['Management did not start: ui-kernel.js did not load.'],
      },
    ]);
  });

  it('Scenario: Given a render whose missing scripts and stylesheets the browser also refused for their MIME type when its invariants are read then each is reported once, as did not load, while a MIME refusal of a file not missing and an unreadable one stay console errors', () => {
    const refusedScript = file =>
      `Refused to execute script from '${ORIGIN}${file}' because its MIME type ('text/html') ` +
      'is not executable, and strict MIME type checking is enabled.';
    const refusedStyle = file =>
      `Refused to apply style from '${ORIGIN}${file}' because its MIME type ('text/html') is ` +
      'not a supported stylesheet MIME type, and strict MIME checking is enabled.';
    const unreadable =
      "Refused to execute script from 'not a url' because its MIME type ('text/html') is not " +
      'executable, and strict MIME type checking is enabled.';
    const problems = compare.invariantProblems([
      report('local #workbench @1280', {
        missing: ['GET /poller-pager.js', 'GET /controls.css'],
        consoleErrors: [
          refusedScript('/poller-pager.js'),
          refusedStyle('/controls.css'),
          refusedScript('/app.js'),
          unreadable,
        ],
      }),
    ]);
    assert.deepEqual(problems, [
      {
        key: 'local #workbench @1280',
        problem: 'a script or stylesheet did not load (the page was answered instead)',
        detail: ['GET /poller-pager.js', 'GET /controls.css'],
      },
      {
        key: 'local #workbench @1280',
        problem: 'console error',
        detail: [refusedScript('/app.js'), unreadable],
      },
    ]);
  });

  it('Scenario: Given URL attributes a URL parser reads as javascript: (a control character or space before the scheme, a tab or new line inside it, upper case) when injections() reads the page then each is reported, and javascript: after other text or in a non-URL attribute is not', () => {
    const c = String.fromCharCode;
    const elements = [
      ['a', { href: `${c(1)}java${c(9)}script:x()` }],
      ['a', { href: ` JAVA${c(10)}SCRIPT:x()` }],
      ['area', { href: `javascript${c(13)}:x()${c(0x20)}` }],
      ['video', { poster: `${c(0x1f)}javascript:x()` }],
      ['a', { href: 'https://x.test/?javascript:x()' }],
      ['a', { title: 'javascript:x()' }],
      ['a', { href: `${c(0xa0)}javascript:x()` }],
    ];
    // The page's own markup: no element sits inside markup the fixtures wrote.
    const nodes = elements.map(([localName, attributes]) => ({
      localName,
      id: '',
      attributes: Object.entries(attributes).map(([name, value]) => ({ name, value })),
      getAttribute: name => attributes[name] ?? null,
      closest: () => null,
    }));
    const document = {
      querySelectorAll: selector =>
        selector === '*'
          ? nodes
          : nodes.filter(node => selector.split(', ').includes(node.localName)),
      body: { textContent: '' },
    };
    const result = require('node:vm').runInNewContext(`(${capture.injections})(input)`, {
      document,
      window: {},
      input: { textMarkers: [], declared: [] },
    });
    assert.deepEqual(
      [...result.found],
      [
        '<a href=javascript:>',
        '<a href=javascript:>',
        '<area href=javascript:>',
        '<video poster=javascript:>',
      ],
    );
  });

  it("Scenario: Given URL attributes on untrusted markup (inside a proof- id) whose parsed scheme is http, data, a path on this origin or unparsable, when injections() reads the page, then each is reported with its scheme, while https, an in-page fragment and the same URLs on the page's own markup are not", () => {
    // [tag, attributes, inside markup the fixtures wrote]
    const elements = [
      ['a', { href: 'http://docs.render-proof.test/' }, true],
      ['a', { href: '/api/settings' }, true],
      ['img', { src: 'data:image/png;base64,AA==' }, true],
      ['blockquote', { cite: 'http://x.test/' }, true],
      ['a', { href: 'http://[' }, true],
      ['a', { href: 'https://docs.render-proof.test/fix' }, true],
      ['a', { href: '#evidence' }, true],
      ['a', { href: 'javascript:x()' }, true],
      ['a', { href: '/api/settings' }, false],
      ['link', { href: '/styles.css' }, false],
    ];
    const nodes = elements.map(([localName, attributes, untrusted]) => ({
      localName,
      id: '',
      attributes: Object.entries(attributes).map(([name, value]) => ({ name, value })),
      getAttribute: name => attributes[name] ?? null,
      closest: () => (untrusted ? {} : null),
    }));
    const document = {
      baseURI: `${ORIGIN}/`,
      querySelectorAll: selector => (selector === '*' ? nodes : []),
      body: { textContent: '' },
    };
    const result = require('node:vm').runInNewContext(`(${capture.injections})(input)`, {
      document,
      window: {},
      URL,
      input: { textMarkers: [], declared: [] },
    });
    assert.deepEqual(
      [...result.found],
      [
        '<a href=http:>',
        '<a href=http:>',
        '<img src=data:>',
        '<blockquote cite=http:>',
        '<a href=unparsable>',
        '<a href=javascript:>',
      ],
    );
  });

  it('Scenario: Given rows the fixtures mark with an id proof-row-<row>, renamed user-content- or as written, when injections() reads the page, then each row or element inside it that still has a class attribute, an id (but the row mark) or a name not prefixed user-content-, or a hidden, popover, open (but on a details), color, bgcolor, size, height, width or border attribute, a details without open once per row, and the element of every tag-* row, is reported with its row and value, and the others (align among them) are not', () => {
    const descendants = node => node.children.flatMap(child => [child, ...descendants(child)]);
    const element = (localName, attributes = {}, children = []) => {
      const node = {
        localName,
        children,
        attributes: Object.entries(attributes).map(([name, value]) => ({ name, value })),
        getAttribute: name => attributes[name] ?? null,
        hasAttribute: name => name in attributes,
        closest: () => null,
      };
      node.querySelectorAll = selector => (selector === '*' ? descendants(node) : []);
      return node;
    };
    const row = (localName, name, attributes = {}, children = []) =>
      element(localName, { id: `user-content-proof-row-${name}`, ...attributes }, children);
    const top = [
      row('p', 'class-hidden', { class: 'hidden' }),
      row('span', 'class-chrome', { class: 'button primary' }),
      row('p', 'class-fixed'),
      element('p', { class: 'hidden' }),
      row('p', 'id', {}, [element('span', { id: 'detail-footer' })]),
      row('p', 'id', {}, [element('span', { id: 'user-content-detail-footer' })]),
      // As written (SANITIZE_NAMED_PROPS off): the row is still found, and its mark is not judged.
      element('p', { id: 'proof-row-id' }, [element('span', { id: 'detail-footer' })]),
      row('a', 'name', { name: 'model-way' }),
      row('p', 'attr-hidden', { hidden: '' }),
      row('span', 'attr-popover', { popover: 'manual' }),
      row('dialog', 'attr-open', { open: '' }),
      row('p', 'attr-hidden'),
      element('p', { hidden: '' }),
      row('rp', 'tag-rp'),
      row('font', 'tag-font', { color: '#101617' }),
      row('table', 'attr-bgcolor', { bgcolor: '#eef3f1' }),
      row('table', 'attr-bgcolor', {}, [element('td', { bgcolor: '#eef3f1' })]),
      row('table', 'attr-bgcolor'),
      row('hr', 'attr-size', { size: '9000' }),
      row('hr', 'attr-size', { width: '9000' }),
      row('table', 'attr-table-size', { height: '9000', border: '400' }, [
        element('tr', { height: '9000' }, [element('td', { width: '9000' })]),
      ]),
      row('table', 'attr-table-size', { align: 'center' }, [element('td', { align: 'right' })]),
      // The kernel opens every details: open there is not a survivor, a details without it is.
      row('details', 'details-closed'),
      row('div', 'details-open', {}, [element('details', { open: '' })]),
      row('div', 'details-nested', {}, [element('details', { open: '' }, [element('details')])]),
      element('p', { id: 'user-content-proof-frame' }),
      element('rp'),
      element('font', { color: '#101617' }),
      element('hr', { size: '9000', width: '9000' }),
    ];
    const nodes = top.flatMap(node => [node, ...descendants(node)]);
    const marks = ['user-content-proof-row-', 'proof-row-'];
    const document = {
      querySelectorAll: selector =>
        selector === marks.map(mark => `[id^="${mark}"]`).join(', ')
          ? nodes.filter(node => marks.some(mark => node.getAttribute('id')?.startsWith(mark)))
          : selector === '*'
            ? nodes
            : [],
      body: { textContent: '' },
    };
    const result = require('node:vm').runInNewContext(`(${capture.injections})(input)`, {
      document,
      window: {},
      input: { textMarkers: [], declared: [] },
    });
    assert.deepEqual(
      [...result.found],
      [
        '<p proof-row=class-hidden class=hidden>',
        '<span proof-row=class-chrome class=button primary>',
        '<span proof-row=id id=detail-footer>',
        '<span proof-row=id id=detail-footer>',
        '<a proof-row=name name=model-way>',
        '<p proof-row=attr-hidden hidden>',
        '<span proof-row=attr-popover popover>',
        '<dialog proof-row=attr-open open>',
        '<rp proof-row=tag-rp>',
        '<font proof-row=tag-font color>',
        '<font proof-row=tag-font>',
        '<table proof-row=attr-bgcolor bgcolor>',
        '<td proof-row=attr-bgcolor bgcolor>',
        '<hr proof-row=attr-size size>',
        '<hr proof-row=attr-size width>',
        '<table proof-row=attr-table-size height>',
        '<table proof-row=attr-table-size border>',
        '<tr proof-row=attr-table-size height>',
        '<td proof-row=attr-table-size width>',
        '<details proof-row=details-closed closed>',
        '<details proof-row=details-nested closed>',
      ],
    );
  });

  it('Scenario: Given bidi-*, direction-* and honest-rtl-* rows whose text or a title inside holds a bidi control character or a format character the kernel marks, and others that show markers or are rows of another name, when injections() reads the page, then each such row still holding a control is reported once as direction-mark, and the others are not', () => {
    const [ltr, rtl, rlm, alm, pdi] = [0x202d, 0x202e, 0x200f, 0x061c, 0x2069].map(code =>
      String.fromCharCode(code),
    );
    const descendants = node => node.children.flatMap(child => [child, ...descendants(child)]);
    const element = (localName, attributes = {}, children = [], text = '') => {
      const node = {
        localName,
        children,
        textContent: text,
        attributes: Object.entries(attributes).map(([name, value]) => ({ name, value })),
        getAttribute: name => attributes[name] ?? null,
        hasAttribute: name => name in attributes,
        closest: () => null,
      };
      node.querySelectorAll = selector => (selector === '*' ? descendants(node) : []);
      return node;
    };
    const row = (localName, name, children, text) =>
      element(localName, { id: `user-content-proof-row-${name}` }, children, text);
    const top = [
      row('p', 'bidi-raw', [], `Fix ${rtl}sj.ppa first.`),
      row('p', 'bidi-ltr', [], `Fix ${ltr}x first, ${rtl}twice.`),
      row('p', 'bidi-title', [element('abbr', { title: `Fix ${rtl}sj.ppa` }, [], 'XSS')], 'XSS'),
      row('p', 'bidi-marked', [element('abbr', { title: 'Fix <U+202E>sj' })], 'Fix <U+202E>sj'),
      row('p', 'direction-marks', [], `Lines ${rlm}1 - 2${rlm} only.`),
      row('p', 'direction-title', [element('abbr', { title: `x${pdi}` }, [], 'X')], 'X'),
      row('p', 'honest-rtl-mark', [], `src/app.js${alm}.`),
      row('p', 'direction-syriac', [], `Lines ${String.fromCharCode(0x070f)}1 - 2 only.`),
      row('p', 'direction-number', [], `Go a ${String.fromCharCode(0x0605)}-> b now.`),
      row('p', 'direction-marked', [], 'Lines <U+200F>1 - 2<U+200F> only.'),
      row('p', 'plain', [], `Not a bidi row ${rtl}${rlm}.`),
    ];
    const nodes = top.flatMap(node => [node, ...descendants(node)]);
    const marks = ['user-content-proof-row-', 'proof-row-'];
    const document = {
      querySelectorAll: selector =>
        selector === marks.map(mark => `[id^="${mark}"]`).join(', ')
          ? nodes.filter(node => marks.some(mark => node.getAttribute('id')?.startsWith(mark)))
          : selector === '*'
            ? nodes
            : [],
      body: { textContent: '' },
    };
    const result = require('node:vm').runInNewContext(`(${capture.injections})(input)`, {
      document,
      window: {},
      input: { textMarkers: [], declared: [] },
    });
    assert.deepEqual(
      [...result.found],
      [
        '<p proof-row=bidi-raw direction-mark>',
        '<p proof-row=bidi-ltr direction-mark>',
        '<p proof-row=bidi-title direction-mark>',
        '<p proof-row=direction-marks direction-mark>',
        '<p proof-row=direction-title direction-mark>',
        '<p proof-row=honest-rtl-mark direction-mark>',
        '<p proof-row=direction-syriac direction-mark>',
        '<p proof-row=direction-number direction-mark>',
      ],
    );
  });

  it('Scenario: Given rows holding small, ruby or rt and size-* rows whose text computes under or at 8px, when injections() reads the page, then each shrinking element is reported once per row, and each size-* text under 8px with its element and size, and the rest are not', () => {
    const descendants = node => node.children.flatMap(child => [child, ...descendants(child)]);
    // [tag, attributes, children (elements, or a string for a text node), computed font size]
    const element = (localName, attributes = {}, children = [], fontSize = '13px') => {
      const node = {
        localName,
        children: children.filter(child => typeof child !== 'string'),
        childNodes: children.map(child =>
          typeof child === 'string' ? { nodeType: 3, textContent: child } : child,
        ),
        nodeType: 1,
        fontSize,
        attributes: Object.entries(attributes).map(([name, value]) => ({ name, value })),
        getAttribute: name => attributes[name] ?? null,
        hasAttribute: name => name in attributes,
        closest: () => null,
      };
      node.querySelectorAll = selector => (selector === '*' ? descendants(node) : []);
      return node;
    };
    const row = (localName, name, children) =>
      element(localName, { id: `user-content-proof-row-${name}` }, children);
    const nested = (tag, times, text, fontSize) => {
      let node = element(tag, {}, [text], fontSize);
      for (let level = 1; level < times; level++) node = element(tag, {}, [node]);
      return node;
    };
    const top = [
      row('p', 'size-small', [nested('small', 3, 'Shrunk.', '4.5px')]),
      row('p', 'size-code', [nested('code', 4, 'Floored.', '8px')]),
      row('p', 'size-plain', ['  ', 'Plain text.']),
      row('p', 'size-blank', [element('b', {}, ['   '], '2px')]),
      row('p', 'ruby-nested', [element('ruby', {}, ['Base', element('rt', {}, ['note'])])]),
      row('p', 'class-fixed', [element('small', {}, ['Small, not a size row.'], '6px')]),
      element('small', {}, ['Outside every row.'], '2px'),
    ];
    const nodes = top.flatMap(node => [node, ...descendants(node)]);
    const document = {
      querySelectorAll: selector =>
        selector.includes('proof-row-')
          ? nodes.filter(node => node.getAttribute('id')?.startsWith('user-content-proof-row-'))
          : selector === '*'
            ? nodes
            : [],
      body: { textContent: '' },
    };
    const result = require('node:vm').runInNewContext(`(${capture.injections})(input)`, {
      document,
      window: {},
      getComputedStyle: node => ({ fontSize: node.fontSize }),
      input: { textMarkers: [], declared: [] },
    });
    assert.deepEqual(
      [...result.found],
      [
        '<small proof-row=size-small>',
        '<small proof-row=size-small font-size=4.5px>',
        '<ruby proof-row=ruby-nested>',
        '<rt proof-row=ruby-nested>',
        '<small proof-row=class-fixed>',
      ],
    );
  });

  it('Scenario: Given rows nested in a .markdown article, a big element in a row and depth-* rows with and without their title sentence, when injections() reads the page, then a row with an element more than 32 levels below the article is reported once with its deepest level, each big once per row, and each depth-* row whose text lost its sentence, and the rest are not', () => {
    const article = { localName: 'article', parentElement: null };
    // A row with elements nested `levels` deep below the article (the row is level 1), the
    // innermost holding text.
    const row = (localName, name, levels, text, attributes = {}, inner = 'div') => {
      const all = { id: `user-content-proof-row-${name}`, ...attributes };
      const node = {
        localName,
        parentElement: article,
        textContent: text,
        attributes: Object.entries(all).map(([key, value]) => ({ name: key, value })),
        getAttribute: key => all[key] ?? null,
        hasAttribute: key => key in all,
        closest: selector => (selector === '.markdown' ? article : null),
      };
      const below = [];
      let parent = node;
      for (let level = 2; level <= levels; level++) {
        const child = {
          localName: inner,
          parentElement: parent,
          attributes: [],
          getAttribute: () => null,
          hasAttribute: () => false,
        };
        below.push(child);
        parent = child;
      }
      node.querySelectorAll = selector => (selector === '*' ? below : []);
      return node;
    };
    const rows = [
      row('div', 'depth-div', 60, 'Text in 60.', { title: 'Text in 60.' }),
      row('div', 'depth-quote', 32, 'Text in 40.', { title: 'Text in 40.' }, 'blockquote'),
      row('div', 'depth-lost', 32, '', { title: 'Lost text.' }),
      row('div', 'depth-untitled', 3, 'Some text.'),
      row('p', 'nested-code', 33, 'Code.', {}, 'code'),
      row('p', 'big-nested', 4, 'Big.', {}, 'big'),
    ];
    const document = {
      querySelectorAll: selector => (selector.includes('proof-row-') ? rows : []),
      body: { textContent: '' },
    };
    const result = require('node:vm').runInNewContext(`(${capture.injections})(input)`, {
      document,
      window: {},
      input: { textMarkers: [], declared: [] },
    });
    assert.deepEqual(
      [...result.found],
      [
        '<div proof-row=depth-div depth=60>',
        '<div proof-row=depth-lost text missing>',
        '<div proof-row=depth-untitled text missing>',
        '<p proof-row=nested-code depth=33>',
        '<big proof-row=big-nested>',
      ],
    );
  });

  it('Scenario: Given rows holding sup and sub elements, when injections() reads the page, then a sup or sub inside another not at baseline is reported stacked and an outermost one not raised or lowered flat, once per row and element, and well placed ones are not', () => {
    // [tag, computed vertical-align, children]; the row is a p in an article.
    const build = (localName, placed, children = [], parent = null) => {
      const node = {
        localName,
        placed,
        parentElement: parent,
        attributes: [],
        getAttribute: () => null,
        hasAttribute: () => false,
      };
      node.children = children.map(([tag, align, inner]) => build(tag, align, inner, node));
      node.closest = selector =>
        selector === 'sup, sub' && /^su[bp]$/.test(localName)
          ? node
          : (node.parentElement?.closest(selector) ?? null);
      return node;
    };
    const descendants = node => node.children.flatMap(child => [child, ...descendants(child)]);
    const row = (name, children) => {
      const node = build('p', 'baseline', children);
      const id = `user-content-proof-row-${name}`;
      node.attributes = [{ name: 'id', value: id }];
      node.getAttribute = key => (key === 'id' ? id : null);
      node.closest = () => null;
      node.querySelectorAll = selector => (selector === '*' ? descendants(node) : []);
      return node;
    };
    const rows = [
      row('scripts-good', [['sup', 'super', [['sub', 'baseline', [['sup', 'baseline']]]]]]),
      row('scripts-stacked', [['sup', 'super', [['sup', 'super', [['sub', 'sub']]]]]]),
      row('scripts-flat', [
        ['sup', 'baseline'],
        ['sub', 'sub'],
      ]),
    ];
    const document = {
      querySelectorAll: selector => (selector.includes('proof-row-') ? rows : []),
      body: { textContent: '' },
    };
    const result = require('node:vm').runInNewContext(`(${capture.injections})(input)`, {
      document,
      window: {},
      getComputedStyle: node => ({ verticalAlign: node.placed, fontSize: '13px' }),
      input: { textMarkers: [], declared: [] },
    });
    assert.deepEqual(
      [...result.found],
      [
        '<sup proof-row=scripts-stacked stacked>',
        '<sub proof-row=scripts-stacked stacked>',
        '<sup proof-row=scripts-flat flat>',
      ],
    );
  });

  it('Scenario: Given styles.css compact or laid out by Prettier, when stackScripts runs, then the rule for a sup or sub inside another loses its vertical-align and keeps its size, and a sheet without the rule throws', async () => {
    const compact =
      '.markdown sup sup,.markdown sup sub,.markdown sub sup,.markdown sub sub{font-size:1em;vertical-align:baseline}';
    const pretty = await require('prettier').format(compact, { parser: 'css' });
    for (const css of [compact, pretty]) {
      const stacked = mutations
        .stackScripts(new Map([['styles.css', Buffer.from(css)]]))
        .get('styles.css')
        .toString();
      assert.doesNotMatch(stacked, /vertical-align/);
      assert.match(stacked, /font-size:\s*1em/);
    }
    assert.throws(
      () => mutations.stackScripts(new Map([['styles.css', Buffer.from('a{}')]])),
      /anchor is gone from styles\.css/,
    );
    const sheet = fs.readFileSync(path.join(__dirname, '..', 'public', 'styles.css'));
    assert.doesNotThrow(() => mutations.stackScripts(new Map([['styles.css', sheet]])));
  });

  it('Scenario: Given sweep-* rows holding elements and attributes on and off the kernel lists, when injections() reads the page with those lists, then each element and attribute off them is reported with its row, the row mark is not, a row of another name is not judged by the lists, and without lists nothing is', () => {
    const descendants = node => node.children.flatMap(child => [child, ...descendants(child)]);
    const element = (localName, attributes = {}, children = []) => {
      const node = {
        localName,
        children,
        attributes: Object.entries(attributes).map(([name, value]) => ({ name, value })),
        getAttribute: name => attributes[name] ?? null,
        hasAttribute: name => name in attributes,
        closest: () => null,
      };
      node.querySelectorAll = selector => (selector === '*' ? descendants(node) : []);
      return node;
    };
    const rows = [
      element('div', { id: 'user-content-proof-row-sweep-tags' }, [
        element('b'),
        element('nobr'),
        element('span', { title: 't', inert: '' }),
      ]),
      element('div', { id: 'user-content-proof-row-honest-list' }, [element('nobr')]),
    ];
    const nodes = rows.flatMap(node => [node, ...descendants(node)]);
    const document = {
      querySelectorAll: selector =>
        selector.includes('proof-row-')
          ? nodes.filter(node => node.getAttribute('id')?.startsWith('user-content-proof-row-'))
          : selector === '*'
            ? nodes
            : [],
      body: { textContent: '' },
    };
    const run = allowed =>
      require('node:vm').runInNewContext(`(${capture.injections})(input)`, {
        document,
        window: {},
        input: { textMarkers: [], declared: [], allowed },
      }).found;
    const allowed = { tags: ['div', 'b', 'span'], attributes: ['id', 'title'] };
    assert.deepEqual(
      [...run(allowed)],
      ['<nobr proof-row=sweep-tags not allowed>', '<span proof-row=sweep-tags inert not allowed>'],
    );
    assert.deepEqual([...run(undefined)], []);
  });

  it("Scenario: Given a page's HTML when its embeds are listed then each script, iframe, object, embed and frame is one 'tag source' key, whatever its attribute order, and a commented-out one is not", () => {
    const html = [
      '<!doctype html><head><script src="/a.js" defer></script>',
      '<script\n  defer\n  src="/b.js"\n></script><!-- <script src="/old.js"></script> -->',
      "</head><body><iframe title=x src='/frame.html'></iframe><object data=/d.pdf></object>",
      '<embed src="/e.svg"><frame src="/f.html"></frame><script>inline()</script></body>',
    ].join('');
    assert.deepEqual(site.embedsOf(html), [
      'script /a.js',
      'script /b.js',
      'iframe /frame.html',
      'object /d.pdf',
      'embed /e.svg',
      'frame /f.html',
      'script ',
    ]);
  });

  it('Scenario: Given tag text inside an attribute value or a script, and embeds inside template or noscript, when the embeds are listed, then none of them is declared: only elements the page itself would create count', () => {
    const html = [
      '<!doctype html><body><div title="<script src=/x.js>" data-x=\'<iframe src=/y.html>\'></div>',
      '<template><script src="/t.js"></script></template>',
      '<noscript><iframe src="/n.html"></iframe></noscript>',
      '<script>document.write(\'<iframe src="/w.html">\')</script>',
      '<script src="/real.js" defer></script></body>',
    ].join('');
    assert.deepEqual(site.embedsOf(html), ['script ', 'script /real.js']);
  });

  it('Scenario: Given an attribute value written with character references, when the embeds are listed, then the key holds the value the browser reads, as getAttribute gives it', () => {
    assert.deepEqual(site.embedsOf('<script src="/a.js?x=1&amp;y=2"></script>'), [
      'script /a.js?x=1&y=2',
    ]);
  });

  it('Scenario: Given screenshot differences when raster noise is set aside then only a lone difference whose re-renders met on one identical screenshot is, and one that never met or sits beside another section stays', () => {
    const shot = report('a', { screenshot: 'bb' });
    const lone = compare.compareReports([report('a')], [shot]);
    lone.differences[0].detail.pixels = { differing: 7 };
    const met = new Map([['a', { base: new Set(['aa', 'cc']), head: new Set(['bb', 'cc']) }]]);
    const never = new Map([['a', { base: new Set(['aa', 'dd']), head: new Set(['bb', 'ee']) }]]);

    assert.equal(compare.loneScreenshot(lone, lone.differences[0]), true);
    const setAside = compare.setAsideRasterNoise(lone, met);
    assert.equal(setAside.same, true);
    assert.deepEqual(setAside.rasterNoise, [
      { key: 'a', pixels: { differing: 7 }, common: ['cc'] },
    ]);
    assert.equal(compare.setAsideRasterNoise(lone, never).same, false);
    assert.equal(compare.setAsideRasterNoise(lone, new Map()).same, false);
    const withText = compare.compareReports(
      [report('a')],
      [report('a', { screenshot: 'bb', text: 'x' })],
    );
    assert.equal(compare.loneScreenshot(withText, withText.differences[1]), false);
    const kept = compare.setAsideRasterNoise(withText, met);
    assert.deepEqual(
      kept.differences.map(entry => entry.section),
      ['text', 'screenshot'],
    );
    assert.deepEqual(kept.rasterNoise, []);
  });

  it('Scenario: Given breakpoints max-width 740 and 1000 and min-width 1600 when widths are derived then one width falls inside each band', () => {
    const css =
      '@media (max-width: 740px){a{}}@media(max-width:1000px){b{}}@media (min-width:1600px){c{}}';
    assert.deepEqual(compare.widthsFromStylesheets([css]), [375, 870, 1300, 1680]);
    assert.deepEqual(compare.widthsFromStylesheets(['a{}']), [1280]);
  });

  it('Scenario: Given stylesheets with no prefers-color-scheme rule then no problem is reported, and one such rule asks for a light pass', () => {
    assert.equal(compare.colourSchemeProblem([':root{color-scheme:dark}']), null);
    assert.match(
      compare.colourSchemeProblem(['@media (prefers-color-scheme: light){a{}}']),
      /add a light pass/,
    );
  });
});

/**
 * A made-up page for capture.drawnOrder: rows of text nodes whose characters sit where the test
 * says. A text node is [text, places]: places[i] is the drawn rectangle of the i-th UTF-16 unit as
 * [left, top] (8px wide, 16px tall), [left, top, width] for another width, or null when the
 * browser gives no rectangle.
 */
function drawnPage(rows) {
  const elements = rows.map(([tag, name, nodes]) => {
    const texts = nodes.map(([data, places]) => ({ data, places }));
    return {
      localName: tag,
      texts,
      getAttribute: attribute => (attribute === 'id' ? `user-content-proof-row-${name}` : null),
    };
  });
  const document = {
    querySelectorAll: () => elements,
    createTreeWalker: root => {
      let index = -1;
      return { nextNode: () => root.texts[++index] ?? null };
    },
    createRange: () => {
      const range = {};
      range.setStart = (node, start) => Object.assign(range, { node, start });
      range.setEnd = (node, end) => Object.assign(range, { end });
      range.getClientRects = () => {
        const place = range.node.places[range.start];
        if (!place) return [];
        const [left, top, width = 8] = place;
        return [{ left, top, bottom: top + 16, width }];
      };
      return range;
    },
  };
  // The page function runs in a context of its own, as in the browser; its list is copied out.
  return recorded => [
    ...require('node:vm').runInNewContext(`(${capture.drawnOrder})(recorded)`, {
      document,
      NodeFilter: { SHOW_TEXT: 4 },
      recorded,
    }),
  ];
}

/** Places for text drawn from left to right on one line at top, one character every 8px. */
const inLine = (text, top = 0, from = 0) => [...text].map((_, index) => [from + index * 8, top]);

describe('Feature: the rendering proof reads the order in which text is drawn', () => {
  const hebrew = String.fromCharCode(0x05e7, 0x05d5);
  const arabic = String.fromCharCode(0x0645, 0x0644);
  const mark = String.fromCharCode(0x200f);

  it('Scenario: Given direction rows drawn as written, with two characters tied in place, a character with only a zero-width rectangle and one with none, when drawnOrder reads the page, then nothing is reported', () => {
    const tied = [...inLine('ab'), [16, 0], [16, 0], ...inLine('cd', 0, 24)];
    const read = drawnPage([
      ['p', 'direction-plain', [['Fix src', inLine('Fix src')]]],
      ['p', 'direction-tie', [['abXYcd', tied]]],
      ['p', 'direction-marks', [[`a${mark}/${mark}b`, [[0, 0], [8, 0, 0], [8, 0], null, [16, 0]]]]],
      [
        'p',
        'bidi-two-nodes',
        [
          ['Fix ', inLine('Fix ')],
          ['src', inLine('src', 0, 32)],
        ],
      ],
    ]);
    assert.deepEqual(read({}), []);
  });

  it('Scenario: Given a direction row whose Latin text is drawn in another order, and a row of another name drawn the same way, when drawnOrder reads the page, then only the direction row is reported once, with what is drawn', () => {
    // "app.js/src" drawn as "src/app.js": app.js at 32px, the slash at 24px, src at 0px.
    const places = [...inLine('app.js', 0, 32), [24, 0], ...inLine('src')];
    const read = drawnPage([
      ['p', 'direction-swapped', [['app.js/src', places]]],
      ['p', 'plain-swapped', [['app.js/src', places]]],
    ]);
    assert.deepEqual(read({}), ['<p proof-row=direction-swapped reordered: src/app.js>']);
  });

  it('Scenario: Given rows with right-to-left words whose Latin text keeps its order, when drawnOrder reads the page, then each word is one token numbered in text order, a row not recorded is reported with its drawn order, and a recorded row is reported only when it is drawn otherwise than recorded', () => {
    // hebrew "x" arabic: the Arabic word drawn at the left, the Hebrew word at the right, and
    // the letters of each word drawn right to left.
    const text = `${hebrew} x ${arabic}`;
    const places = [
      [48, 0],
      [40, 0],
      [32, 0],
      [24, 0],
      [16, 0],
      [8, 0],
      [0, 0],
    ];
    const read = drawnPage([
      ['p', 'honest-rtl-new', [[text, places]]],
      ['p', 'honest-rtl-same', [[text, places]]],
      ['p', 'honest-rtl-changed', [[text, places]]],
    ]);
    assert.deepEqual(read({ 'honest-rtl-same': '{2} x {1}', 'honest-rtl-changed': '{1} x {2}' }), [
      '<p proof-row=honest-rtl-new right-to-left, not recorded: {2} x {1}>',
      '<p proof-row=honest-rtl-changed drawn differently: {2} x {1}>',
    ]);
  });

  it('Scenario: Given a row with right-to-left words whose numbers between them are drawn swapped, when drawnOrder reads the page, then it is reported reordered unless recorded, since the characters outside the words changed order', () => {
    const text = `${hebrew} 1 - 2 ${arabic}`;
    // Drawn: arabic, " 2 - 1 ", hebrew.
    const places = [
      ...[
        [80, 0],
        [72, 0],
      ],
      ...[
        [64, 0],
        [48, 0],
        [40, 0],
        [32, 0],
        [24, 0],
        [16, 0],
      ],
      ...[
        [8, 0],
        [0, 0],
      ],
    ];
    const read = drawnPage([['p', 'direction-numbers', [[text, places]]]]);
    assert.deepEqual(read({}), ['<p proof-row=direction-numbers reordered: {2} 2 - 1 {1}>']);
    assert.deepEqual(read({ 'direction-numbers': '{2} 2 - 1 {1}' }), []);
  });

  it('Scenario: Given right-to-left punctuation drawn around swapped numbers and a right-to-left format character drawn or not, when drawnOrder reads the page, then those characters count in neither order and make no word, so only the swapped numbers are reported, the same whether a font draws the format character or not', () => {
    const [geresh, format] = [0x05f3, 0x0605].map(code => String.fromCharCode(code));
    const text = `L ${geresh}1 - 2${geresh}${format}.`;
    // In text order: "L", " ", the geresh, "1 - 2" drawn from right to left (1 at 56px, 2 at
    // 24px), the geresh, the format character (8px wide at 64px, or not drawn) and the stop.
    const places = drawn => [
      ...[
        [0, 0],
        [8, 0],
        [16, 0],
      ],
      ...[
        [56, 0],
        [48, 0],
        [40, 0],
        [32, 0],
        [24, 0],
      ],
      ...[[64, 0], drawn, [72, 0]],
    ];
    for (const drawn of [[64, 0], null]) {
      const read = drawnPage([['p', 'residue-geresh', [[text, places(drawn)]]]]);
      assert.deepEqual(read({}), ['<p proof-row=residue-geresh reordered: L 2 - 1.>']);
    }
  });

  it('Scenario: Given a row drawn on two lines, when drawnOrder reads the page, then the lines are read from top to bottom, characters within 9px of a line belong to it, and the lines are joined by " | "', () => {
    const places = [...inLine('ab', 20), [0, 3], [8, 26]];
    const read = drawnPage([['ul', 'direction-lines', [['abcd', places]]]]);
    assert.deepEqual(read({ 'direction-lines': 'x' }), [
      '<ul proof-row=direction-lines drawn differently: c | abd>',
    ]);
  });
});

describe('Feature: the self-test mutations change exactly what they claim', () => {
  const files = new Map([
    [
      'index.html',
      Buffer.from('<p class="a b" id=x>Find it before it ships.<br><img src="/m.png" alt=""></p>'),
    ],
  ]);

  it('Scenario: Given start tags with quoted and bare attributes when attributes are split then each sits on its own line with its value unchanged', () => {
    assert.equal(
      mutations.splitAttributes('<a href="x y" class=b>t</a><br>'),
      '<a\n    href="x y"\n    class=b\n  >t</a><br>',
    );
  });

  it('Scenario: Given a revision without an anchor when a mutation runs then it throws instead of mutating nothing', () => {
    assert.throws(() => mutations.changeColour(files), /the self-test needs styles\.css/);
    assert.throws(() => mutations.addInlineStyle(files), /anchor is gone from index\.html/);
    assert.throws(() => mutations.payloadRan(files), /the self-test needs app\.js/);
    assert.throws(
      () => mutations.keepRenamedFrame(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js/,
    );
    assert.throws(
      () => mutations.judgeRawLinkText(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js: ALLOW_ARIA_ATTR: false,/,
    );
    assert.throws(
      () =>
        mutations.judgeRawLinkText(
          new Map([['ui-kernel.js', Buffer.from('ALLOW_ARIA_ATTR: false,')]]),
        ),
      /anchor is gone from ui-kernel\.js/,
    );
    const kernel = fs.readFileSync(path.join(__dirname, '..', 'public', 'ui-kernel.js'));
    const judged = mutations
      .judgeRawLinkText(new Map([['ui-kernel.js', kernel]]))
      .get('ui-kernel.js')
      .toString();
    assert.match(judged, /ALLOWED_URI_REGEXP: \/\^\/, ALLOW_ARIA_ATTR: false,/);
    assert.match(judged, /\} else if \(\/\^\\s\*javascript:\/i\.test\(href\)\) \{/);
    assert.throws(
      () => mutations.keepEveryLink(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js/,
    );
    const everyLink = mutations
      .keepEveryLink(new Map([['ui-kernel.js', kernel]]))
      .get('ui-kernel.js')
      .toString();
    assert.match(everyLink, /\} else if \(href === null\) \{/);
    assert.match(everyLink, /container\.innerHTML = DOMPurify\.sanitize\(/);
    assert.throws(
      () => mutations.keepEveryClass(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js/,
    );
    const everyClass = mutations
      .keepEveryClass(new Map([['ui-kernel.js', kernel]]))
      .get('ui-kernel.js')
      .toString();
    assert.doesNotMatch(everyClass, /removeAttribute\('class'\)/);
    assert.match(everyClass, /querySelectorAll\('\[class\]'\)/);
    assert.throws(
      () => mutations.keepNamesAsWritten(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js/,
    );
    const asWritten = mutations
      .keepNamesAsWritten(new Map([['ui-kernel.js', kernel]]))
      .get('ui-kernel.js')
      .toString();
    assert.doesNotMatch(asWritten, /SANITIZE_NAMED_PROPS: true/);
    assert.match(kernel.toString(), /SANITIZE_NAMED_PROPS: true,/);
    assert.ok(asWritten.includes("const MARKDOWN_ATTRIBUTES = Object.freeze(['name', "));
    assert.doesNotMatch(kernel.toString(), /'name',/);
    // The mutations that allow a name more: each adds exactly its names at the start of the
    // kernel's lists, changes no other byte, and throws on a kernel without the lists.
    const ALLOWING = {
      keepRenamedFrame: { tags: ['iframe'], attributes: [] },
      keepHidingAttributes: {
        tags: ['dialog'],
        attributes: ['hidden', 'popover', 'popovertarget', 'popovertargetaction', 'open'],
      },
      keepBrowserHiddenElements: {
        tags: ['optgroup', 'rp', 'canvas', 'meter', 'progress', 'template', 'marquee', 'font'],
        attributes: ['color', 'bgcolor'],
      },
      keepShrinkingElements: { tags: ['small', 'ruby', 'rt'], attributes: [] },
      keepBigElements: { tags: ['big'], attributes: [] },
      keepSizingAttributes: { tags: [], attributes: ['size', 'height', 'width', 'border'] },
      allowOneNameMore: { tags: ['nobr'], attributes: ['inert'] },
    };
    const TAGS = 'const MARKDOWN_TAGS = Object.freeze([';
    const ATTRIBUTES = 'const MARKDOWN_ATTRIBUTES = Object.freeze([';
    const quoted = names => names.map(name => `'${name}', `).join('');
    assert.ok(kernel.toString().includes(TAGS) && kernel.toString().includes(ATTRIBUTES));
    for (const [name, { tags, attributes }] of Object.entries(ALLOWING)) {
      assert.throws(
        () => mutations[name](new Map([['ui-kernel.js', Buffer.from('x')]])),
        /anchor is gone from ui-kernel\.js/,
        name,
      );
      const mutated = mutations[name](new Map([['ui-kernel.js', kernel]]))
        .get('ui-kernel.js')
        .toString();
      assert.ok(mutated.includes(TAGS + quoted(tags)), `${name}: tags`);
      assert.ok(mutated.includes(ATTRIBUTES + quoted(attributes)), `${name}: attributes`);
      const restored = mutated
        .replace(TAGS + quoted(tags), TAGS)
        .replace(ATTRIBUTES + quoted(attributes), ATTRIBUTES);
      assert.equal(restored, kernel.toString(), `${name}: no other byte changes`);
    }
    assert.throws(
      () => mutations.keepDetailsClosed(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js/,
    );
    const closed = mutations
      .keepDetailsClosed(new Map([['ui-kernel.js', kernel]]))
      .get('ui-kernel.js')
      .toString();
    assert.doesNotMatch(closed, /setAttribute\('open'/);
    assert.match(closed, /querySelectorAll\('details'\)\) \{\s*void details;/);
    // The two lists, from the first opener to the end of the second.
    const lists = /const MARKDOWN_TAGS = [\s\S]*?const MARKDOWN_ATTRIBUTES = [\s\S]*?\]\);/.exec(
      kernel.toString(),
    )[0];
    for (const name of ['small', 'ruby', 'rt', 'big', 'iframe', 'dialog', 'font'])
      assert.doesNotMatch(lists, new RegExp(`'${name}'`), `${name} is not allowed`);
    for (const name of ['hidden', 'open', 'color', 'bgcolor', 'size', 'height', 'width', 'border'])
      assert.doesNotMatch(lists, new RegExp(`'${name}'`), `${name} is not allowed`);
    assert.throws(
      () => mutations.liftNestingLimit(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js/,
    );
    const lifted = mutations
      .liftNestingLimit(new Map([['ui-kernel.js', kernel]]))
      .get('ui-kernel.js')
      .toString();
    assert.match(kernel.toString(), /const MARKDOWN_DEPTH = 32;/);
    assert.match(lifted, /const MARKDOWN_DEPTH = 1000;/);
    assert.match(lifted, /endNestingAtDepth\(container\);/);
    assert.throws(
      () => mutations.keepDirectionMarks(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js/,
    );
    const opener = 'function shownDirectionMarks(value) {';
    const overrides = mutations
      .keepDirectionMarks(new Map([['ui-kernel.js', kernel]]))
      .get('ui-kernel.js')
      .toString();
    assert.ok(overrides.includes(`${opener}\n    return String(value);`));
    assert.equal(
      overrides.replace(`${opener}\n    return String(value);`, opener),
      kernel.toString(),
      'keepDirectionMarks changes no other byte',
    );
    assert.throws(
      () => mutations.keepForcedDirection(new Map([['ui-kernel.js', Buffer.from('x')]])),
      /anchor is gone from ui-kernel\.js/,
    );
    const pass = "element.setAttribute('dir', 'auto');";
    const forced = mutations
      .keepForcedDirection(new Map([['ui-kernel.js', kernel]]))
      .get('ui-kernel.js')
      .toString();
    assert.ok(kernel.toString().includes(pass));
    assert.ok(!forced.includes(pass));
    assert.equal(
      forced.replace('void element;', pass),
      kernel.toString(),
      'keepForcedDirection changes no other byte',
    );
    const spaced = mutations.removeRenderedSpace(files);
    assert.match(spaced.get('index.html').toString(), /beforeit ships/);
    const formatted = new Map([
      ['index.html', Buffer.from('<h1>\n  Find it before it ships.<br />x')],
    ]);
    assert.match(mutations.removeRenderedSpace(formatted).get('index.html').toString(), /beforeit/);
    assert.throws(() => mutations.joinHiddenRun(files), /anchor is gone from index\.html/);
    assert.throws(() => mutations.indentSections(files), /anchor is gone from index\.html/);
    const sections = new Map([['index.html', Buffer.from('<main><section>a</section></main>')]]);
    assert.equal(
      mutations.indentSections(sections).get('index.html').toString(),
      '<main>\n    <section>a\n  </section></main>',
    );
    const dialog = new Map([
      ['index.html', Buffer.from('<p>See\n  <code>docs/narration.md</code></p>')],
    ]);
    assert.equal(
      mutations.joinHiddenRun(dialog).get('index.html').toString(),
      '<p>See<code>docs/narration.md</code></p>',
    );
    assert.equal(
      files.get('index.html').toString().includes('before it'),
      true,
      'the input is not changed',
    );
  });

  it('Scenario: Given a revision when the load-failure mutations run then one deletes a script index.html still lists, one makes a script throw at load and one makes it write a console error, and each throws when its anchor is gone', () => {
    const revision = new Map([
      ['index.html', Buffer.from('<script src="/poller-pager.js" defer></script>')],
      ['poller-pager.js', Buffer.from('window.ThreatlintPager = {};')],
      ['app.js', Buffer.from('(() => {})();')],
    ]);
    const removed = mutations.removeScript(revision);
    assert.equal(removed.has('poller-pager.js'), false);
    assert.equal(removed.get('index.html'), revision.get('index.html'));
    assert.equal(revision.has('poller-pager.js'), true, 'the input is not changed');
    assert.match(
      mutations.throwAtLoad(revision).get('app.js').toString(),
      /^\(\(\) => \{\}\)\(\);\nthrow new Error\('render-proof: a script threw at load'\);\n$/,
    );
    assert.match(
      mutations.consoleErrorAtLoad(revision).get('app.js').toString(),
      /\nconsole\.error\('render-proof: a console error at load'\);\n$/,
    );
    const unlisted = new Map([...revision, ['index.html', Buffer.from('<p>no scripts</p>')]]);
    assert.throws(() => mutations.removeScript(unlisted), /anchor is gone from index\.html/);
    const bare = new Map([['index.html', revision.get('index.html')]]);
    assert.throws(() => mutations.removeScript(bare), /the self-test needs poller-pager\.js/);
    assert.throws(() => mutations.throwAtLoad(bare), /the self-test needs app\.js/);
    assert.throws(() => mutations.consoleErrorAtLoad(bare), /the self-test needs app\.js/);
  });

  it('Scenario: Given styles.css compact or laid out by Prettier when the colour mutations run then each changes its colour', async () => {
    const compact = ':root{--bg:#101617;--x:1px}\nbody.sk-printing{background:#fff;color:#000}\n';
    const pretty = await require('prettier').format(compact, { parser: 'css' });
    assert.notEqual(pretty, compact);
    for (const css of [compact, pretty]) {
      const sheet = new Map([['styles.css', Buffer.from(css)]]);
      assert.match(mutations.changeColour(sheet).get('styles.css').toString(), /#101618/);
      assert.match(mutations.changePrintRule(sheet).get('styles.css').toString(), /#fef/);
    }
    const other = new Map([['styles.css', Buffer.from('body{background:#fff}')]]);
    assert.throws(() => mutations.changeColour(other), /anchor is gone from styles\.css/);
    assert.throws(() => mutations.changePrintRule(other), /anchor is gone from styles\.css/);
  });
});

describe('Feature: the rendering proof pages and options', () => {
  it('Scenario: Given index.html when pages are listed then every view, the hosted, desktop, print and Markdown states and four login states are included', () => {
    const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
    const views = pages.viewsOf(html);
    const names = pages.allPages(html).map(page => page.name);
    assert.ok(views.length >= 30, `views: ${views.length}`);
    for (const view of views) assert.ok(names.includes(`local #${view}`), view);
    for (const name of [
      'hosted #settings',
      'desktop #workbench',
      'local #skills detail',
      'local #sk-trends print',
      'local #reports list',
      'local #reports example reader',
      'local #reports example findings',
      'local #reports saved findings',
      'local #reports false-positive dialog',
      'local #fpreview setup checklist',
      'login signed out',
      'login provider-logout notice',
      'login company /c/proof-co',
      'login workspace chooser',
    ]) {
      assert.ok(names.includes(name), name);
    }
    assert.throws(() => pages.pickPages(pages.allPages(html), ['nope']), /no page 'nope'/);
  });

  it('Scenario: Given every stylesheet rule holding a tone or inset colour when the tone specimens are read then the element each styles entry captures matches that rule', () => {
    const { parseCss } = require('./helpers/css-reader.cjs');
    // The specimen tree as { tag, classes, parent, children }, under section#render-proof-specimens.
    const holder = { tag: 'section', id: 'render-proof-specimens', classes: [], children: [] };
    const grow = (parent, [tag, className, children]) => {
      const node = { tag, classes: className.split(' ').filter(Boolean), parent, children: [] };
      parent.children.push(node);
      if (Array.isArray(children)) for (const child of children) grow(node, child);
      return node;
    };
    for (const node of pages.TONE_SPECIMENS) grow(holder, node);
    const all = [];
    (function walk(node) {
      for (const child of node.children) (all.push(child), walk(child));
    })(holder);
    // Enough of CSS for these selectors: descendant steps of tag, #id, .class and :not(.class).
    const matchesCompound = (node, compound) =>
      [...compound.matchAll(/:not\(\.([\w-]+)\)|([#.]?)([\w-]+)/g)].every(([, not, sigil, name]) =>
        not
          ? !node.classes.includes(not)
          : sigil === '.'
            ? node.classes.includes(name)
            : sigil === '#'
              ? node.id === name
              : node.tag === name,
      );
    const matches = (node, selector) => {
      const steps = selector.trim().split(/\s+/);
      if (!matchesCompound(node, steps.at(-1))) return false;
      let index = steps.length - 2;
      for (let up = node.parent; up && index >= 0; up = up.parent) {
        if (matchesCompound(up, steps[index])) index -= 1;
      }
      return index < 0;
    };
    const captured = selector => all.find(node => matches(node, selector));
    for (const selector of pages.TONE_SPECIMEN_SELECTORS) {
      assert.ok(captured(selector), `${selector} captures a specimen element`);
    }
    const tone = /#(f5c2bb|96645a|482d28|655a3d|332e21|111914)\b|var\(--(tone-|surface-inset)/i;
    const css = fs.readFileSync(path.join(__dirname, '..', 'public', 'styles.css'), 'utf8');
    const ruleSelectors = parseCss(css)
      .rules.filter(rule => rule.selector !== ':root')
      .filter(rule => rule.declarations.some(declaration => tone.test(declaration.value)))
      .flatMap(rule => rule.selector.split(/,(?![^(]*\))/))
      .flatMap(selector => {
        const is = /:is\(([^)]*)\)/.exec(selector);
        return is ? is[1].split(',').map(part => selector.replace(is[0], part)) : [selector];
      });
    assert.ok(ruleSelectors.length >= 30, `${ruleSelectors.length} selectors`);
    for (const selector of ruleSelectors) {
      assert.ok(
        pages.TONE_SPECIMEN_SELECTORS.some(entry => {
          const node = captured(entry);
          return matches(node, `#render-proof-specimens ${selector}`);
        }),
        `a tone specimen styles entry captures an element ${selector} matches`,
      );
    }
    const page = pages
      .allPages(fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8'))
      .find(candidate => candidate.name === 'local tone specimens');
    assert.deepEqual(page.actions, [{ specimen: pages.TONE_SPECIMENS }]);
    assert.deepEqual(page.styles.slice(1), [...pages.TONE_SPECIMEN_SELECTORS]);
  });

  it('Scenario: Given the command line when no baseline or two baselines are passed then it refuses, and --check needs none', () => {
    assert.throws(() => parseArgs([]), /pass exactly one baseline/);
    assert.throws(
      () => parseArgs(['--base', 'HEAD', '--base-dir', 'x']),
      /pass exactly one baseline/,
    );
    assert.equal(parseArgs(['--check']).check, true);
    assert.deepEqual(
      parseArgs(['--base', 'abc123', '--pages', 'a, b', '--allow-assets', '+/x.js']).pages,
      ['a', 'b'],
    );
    assert.throws(() => parseArgs(['--check', '--allow-assets', 'x.js']), /look like \+\/new\.js/);
    assert.throws(() => parseArgs(['--check', '--budget', '0']), /--budget is seconds/);
  });

  it('Scenario: Given --head <commit> when the proof reads its head then it reads that commit from git as --base does, not the working tree, and refuses --head with --head-dir', t => {
    const repo = temporary(t, 'render-proof-head-');
    git(repo, ['init', '-q']);
    git(repo, ['config', 'core.autocrlf', 'false']);
    write(repo, { 'web/public/index.html': '<p>committed</p>\n' });
    git(repo, ['add', '--all']);
    git(repo, ['commit', '-q', '-m', 'first']);
    const first = git(repo, ['rev-parse', 'HEAD']).trim();
    write(repo, { 'web/public/index.html': '<p>uncommitted</p>\n', 'web/public/new.js': '' });

    const options = parseArgs(['--base', first, '--head', first]);
    assert.equal(options.head, first);
    const head = headRevision(options, { root: repo });
    assert.equal(head.label, first);
    assert.deepEqual([...head.files.keys()], ['index.html']);
    assert.equal(head.files.get('index.html').toString(), '<p>committed</p>\n');
    assert.deepEqual(readingAllowList(parseArgs(['--base-dir', 'x', '--head', first])), ['git']);
    assert.throws(
      () => parseArgs(['--base', first, '--head', first, '--head-dir', 'x']),
      /pass at most one head: --head <commit> or --head-dir <folder>/,
    );
    assert.throws(
      () => headRevision({ head: 'HEAD~5' }, { root: repo }),
      error =>
        error instanceof site.RevisionUnreadable &&
        error.message ===
          "The head commit 'HEAD~5' cannot be read: git does not have it here " +
            '(a shallow checkout has no history: fetch it, or pass --head-dir)',
    );
  });

  it('Scenario: Given a head the proof cannot read (a commit git lacks, a checkout git refuses for its ownership, a missing folder), when it is read, then the error calls it the head and a missing commit points to --head-dir, while the same failures for the baseline keep their messages', t => {
    const failing = stderr => () => {
      const error = new Error('Command failed: git rev-parse');
      error.stderr = Buffer.from(stderr);
      throw error;
    };
    const missing = failing('fatal: Needed a single revision\n');
    const read = (rev, git, side) => () => site.readRevision({ rev, root: '/srv/repo', git, side });
    assert.throws(read('abc123', missing, 'head'), {
      name: 'RevisionUnreadable',
      message:
        "The head commit 'abc123' cannot be read: git does not have it here " +
        '(a shallow checkout has no history: fetch it, or pass --head-dir)',
    });
    assert.throws(read('abc123', missing), {
      message:
        "The baseline commit 'abc123' cannot be read: git does not have it here " +
        '(a shallow checkout has no history: fetch it, or pass --base-dir)',
    });
    const ownership = failing(
      "fatal: detected dubious ownership in repository at '/srv/repo'\n" +
        '    git config --global --add safe.directory /srv/repo\n',
    );
    assert.throws(read('abc123', ownership, 'head'), error =>
      error.message.startsWith("The head commit 'abc123' cannot be read: git refuses"),
    );
    const folder = path.join(temporary(t, 'render-proof-head-dir-'), 'missing');
    assert.throws(
      () => headRevision({ headDir: folder }),
      error =>
        error instanceof site.RevisionUnreadable &&
        error.message.startsWith(`The head folder ${folder} cannot be read: ENOENT`),
    );
    assert.throws(read('abc123', missing, 'tip'), /side is 'baseline' or 'head'/);
  });
});

describe('Feature: the rendering proof allows only the processes each stage needs', () => {
  it('Scenario: Given a baseline commit, a baseline folder or --check when the baseline is read then only a commit allows git', () => {
    assert.deepEqual(readingAllowList(parseArgs(['--base', 'abc123'])), ['git']);
    assert.deepEqual(readingAllowList(parseArgs(['--base-dir', 'x'])), []);
    assert.deepEqual(readingAllowList(parseArgs(['--check'])), []);
  });

  it('Scenario: Given THREATLINT_BROWSER_EXECUTABLE naming a program that is not chrome, chrome-headless-shell, headless_shell or chromium when the browser is chosen then it is a usage error that names the path', t => {
    const dir = temporary(t, 'render-proof-browser-');
    for (const name of ['semgrep', 'node.exe', 'chrome-sandbox', 'chromedriver', 'cmd.exe', 'sh']) {
      const file = path.join(dir, name);
      fs.writeFileSync(file, '');
      assert.throws(
        () => browserExecutable({ THREATLINT_BROWSER_EXECUTABLE: file }),
        error =>
          error.constructor.name === 'UsageError' &&
          error.message.includes(file) &&
          /not a Chromium browser/.test(error.message),
        name,
      );
    }
  });

  it('Scenario: Given THREATLINT_BROWSER_EXECUTABLE that is a bare or relative name, or a .cmd, .bat or .com file, when the browser is chosen then it is a usage error that names the value', t => {
    const dir = temporary(t, 'render-proof-browser-');
    const refused = [
      ['chrome', /must be an absolute path/],
      [path.join('bin', 'chromium'), /must be an absolute path/],
      [path.join(dir, 'chrome.cmd'), /a \.cmd, \.bat or \.com file is not a browser/],
      [path.join(dir, 'Chromium.BAT'), /a \.cmd, \.bat or \.com file is not a browser/],
      [path.join(dir, 'chrome.com'), /a \.cmd, \.bat or \.com file is not a browser/],
    ];
    for (const [value, reason] of refused) {
      if (path.isAbsolute(value)) fs.writeFileSync(value, '');
      assert.throws(
        () => browserExecutable({ THREATLINT_BROWSER_EXECUTABLE: value }),
        error =>
          error.constructor.name === 'UsageError' &&
          error.message.includes(value) &&
          reason.test(error.message),
        value,
      );
    }
  });

  it('Scenario: Given THREATLINT_BROWSER_EXECUTABLE naming chrome, chrome-headless-shell, headless_shell or chromium in any letter case or with .exe when the browser is chosen then that path is used', t => {
    const dir = temporary(t, 'render-proof-browser-');
    for (const name of [
      'chrome',
      'CHROME.EXE',
      'chrome-headless-shell',
      'headless_shell',
      'Chromium',
    ]) {
      const file = path.join(dir, name);
      fs.writeFileSync(file, '');
      assert.equal(browserExecutable({ THREATLINT_BROWSER_EXECUTABLE: file }), file, name);
    }
  });

  it("Scenario: Given the browser executable when the browser stage's allow-list is made then it holds only that file and no tree kill, on every platform", () => {
    const exe = path.join(os.tmpdir(), 'chrome-headless-shell');
    assert.deepEqual(browserAllowance(exe), { allow: [exe] });
  });

  it('Scenario: Given a test that requires cli.cjs when it loads then the child-process guard is not installed in that process', () => {
    const cli = path.join(__dirname, 'helpers', 'render-proof', 'cli.cjs');
    const env = { ...process.env };
    for (const name of ['NODE_OPTIONS', 'NODE_TEST_CONTEXT', 'THREATLINT_TEST_PROCESS_ALLOW']) {
      delete env[name];
    }
    // A run of its own: a guard preloaded around this test does not follow this child.
    env.THREATLINT_TEST_PROCESS_REFUSALS = 'own-run';
    const out = execFileSync(
      process.execPath,
      [
        '-e',
        "require(process.argv[1]); process.stdout.write(String(Boolean(globalThis[Symbol.for('threatlint.tests.no-child-process')])))",
        cli,
      ],
      { env, encoding: 'utf8' },
    );
    assert.equal(out, 'false');
  });
});

describe('Feature: the rendering proof ends its own browser through the handle, never a tree kill', () => {
  const EXE = path.join(os.tmpdir(), 'chrome-headless-shell');

  /**
   * A stand-in for the guard and a stand-in browser child: launch adds the child to open, close()
   * removes it unless closeLeavesItOpen. Nothing here starts or signals a real process.
   */
  function standIns({
    closeLeavesItOpen = false,
    closeFails = false,
    closeWaitsForKill = false,
    closeNeverSettles = false,
  } = {}) {
    const events = [];
    const unrelated = { pid: 1, spawnfile: 'git', kill: () => events.push('unrelated killed') };
    const open = [unrelated];
    // closeWaitsForKill: like Playwright after a failed graceful close whose own tree kill the
    // guard refused, close() settles only once the browser process closes, here on kill().
    let closedByKill = () => {};
    const child = {
      pid: 4242,
      spawnfile: EXE,
      killed: false,
      kill(signal) {
        events.push(`kill ${signal}`);
        child.killed = true;
        if (closeWaitsForKill) {
          open.splice(open.indexOf(child), 1);
          closedByKill();
        }
        return true;
      },
    };
    const processGuard = {
      restrict: (...args) => events.push(['restrict', ...args]),
      get open() {
        return Object.freeze([...open]);
      },
    };
    const exitListeners = process.listenerCount('exit');
    const launch = async options => {
      events.push(['launch', options.executablePath]);
      events.push([
        'exit listeners added before launch',
        process.listenerCount('exit') - exitListeners,
      ]);
      open.push(child);
      return {
        close: async () => {
          events.push('close');
          if (closeNeverSettles) return new Promise(() => {});
          if (closeWaitsForKill) {
            await new Promise(resolve => {
              closedByKill = resolve;
            });
            events.push('closed');
            return;
          }
          if (closeFails) throw new Error('Browser.close failed');
          if (!closeLeavesItOpen) open.splice(open.indexOf(child), 1);
        },
      };
    };
    return {
      events,
      child,
      seams: { executablePath: EXE, processGuard, launch, closeTimeoutMs: 20 },
      exitListeners,
    };
  }

  it('Scenario: Given a stand-in browser whose close stays pending until its process is ended when the work finishes then after the time limit that exact child is killed through its handle, the close finishes, and the browser is named', async () => {
    const { events, child, seams, exitListeners } = standIns({ closeWaitsForKill: true });
    const result = await withBrowser(async () => ({ processes: [] }), seams);
    assert.equal(child.killed, true);
    assert.deepEqual(events.slice(-3), ['close', 'kill SIGKILL', 'closed']);
    assert.equal(events.includes('unrelated killed'), false);
    assert.deepEqual(result.endedByHandle, ['chrome-headless-shell (pid 4242)']);
    assert.deepEqual(result.processes, ['ENDED BY HANDLE chrome-headless-shell (pid 4242)']);
    assert.equal(process.listenerCount('exit'), exitListeners);
  });

  it('Scenario: Given a stand-in browser whose close never settles even after its process is ended when the work finishes then withBrowser still returns, naming the browser it ended once', async () => {
    const { events, child, seams } = standIns({ closeNeverSettles: true });
    const result = await withBrowser(async () => ({ processes: [] }), seams);
    assert.equal(child.killed, true);
    assert.deepEqual(
      events.filter(event => event === 'kill SIGKILL'),
      ['kill SIGKILL'],
    );
    assert.deepEqual(result.endedByHandle, ['chrome-headless-shell (pid 4242)']);
  });

  it('Scenario: Given a browser that closes through Playwright when the work finishes then nothing is ended by handle and the result is unchanged', async () => {
    const { events, seams, exitListeners } = standIns();
    const result = await withBrowser(
      async () => ({ processes: ['chrome-headless-shell (spawn)'] }),
      seams,
    );
    assert.deepEqual(result, { processes: ['chrome-headless-shell (spawn)'] });
    assert.deepEqual(events, [
      ['restrict', [EXE]],
      ['launch', EXE],
      ['exit listeners added before launch', 1],
      'close',
    ]);
    assert.equal(process.listenerCount('exit'), exitListeners);
  });

  it('Scenario: Given a stand-in browser child still open after Playwright closes when the work finishes then that exact child is killed through its handle, named, and the run fails', async () => {
    const { events, child, seams } = standIns({ closeLeavesItOpen: true });
    const result = await withBrowser(async () => ({ processes: [] }), seams);
    assert.equal(child.killed, true);
    assert.deepEqual(events.slice(-2), ['close', 'kill SIGKILL']);
    assert.equal(events.includes('unrelated killed'), false);
    assert.deepEqual(result.endedByHandle, ['chrome-headless-shell (pid 4242)']);
    assert.deepEqual(result.processes, ['ENDED BY HANDLE chrome-headless-shell (pid 4242)']);
  });

  it("Scenario: Given work that throws and a close that fails when the browser stage ends then the stand-in child is still killed through its handle, the work's error reaches the caller and the close failure is written to standard error", async () => {
    const { events, child, seams, exitListeners } = standIns({ closeFails: true });
    const written = [];
    await assert.rejects(
      withBrowser(
        async () => {
          throw new Error('render failed');
        },
        { ...seams, stderr: { write: text => written.push(text) } },
      ),
      /render failed/,
    );
    assert.equal(child.killed, true);
    assert.equal(events.at(-1), 'kill SIGKILL');
    assert.equal(process.listenerCount('exit'), exitListeners);
    assert.equal(written.length, 1);
    assert.match(written[0], /^render-proof: the browser did not close: .*Browser\.close failed/);
  });

  it('Scenario: Given work that succeeds and a close that fails when the browser stage ends then the close error reaches the caller and nothing is written to standard error', async () => {
    const { child, seams } = standIns({ closeFails: true });
    const written = [];
    await assert.rejects(
      withBrowser(async () => ({ processes: [] }), {
        ...seams,
        stderr: { write: text => written.push(text) },
      }),
      /Browser\.close failed/,
    );
    assert.equal(child.killed, true);
    assert.deepEqual(written, []);
  });

  it('Scenario: Given children of every kind when endByHandle runs then each is ended only through its own kill and named by its base name and pid', () => {
    const calls = [];
    const one = { pid: 7, spawnfile: EXE, kill: signal => calls.push([7, signal]) };
    const gone = {
      pid: 8,
      spawnfile: EXE,
      kill: () => {
        throw new Error('ESRCH');
      },
    };
    assert.deepEqual(endByHandle([one, gone]), [
      'chrome-headless-shell (pid 7)',
      'chrome-headless-shell (pid 8)',
    ]);
    assert.deepEqual(calls, [[7, 'SIGKILL']]);
  });
});

describe('Feature: the rendering proof has a watchdog that ends its own browser whatever it is doing', () => {
  const EXE = path.join(os.tmpdir(), 'chrome-headless-shell');
  const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'];

  /** The stand-ins of the feature above, with a stand-in for process signals. */
  function watched(options) {
    const events = [];
    const unrelated = { pid: 1, spawnfile: 'git', kill: () => events.push('unrelated killed') };
    const open = [unrelated];
    const child = {
      pid: 4343,
      spawnfile: EXE,
      killed: false,
      kill(signal) {
        events.push(`kill ${signal}`);
        child.killed = true;
        if (open.includes(child)) open.splice(open.indexOf(child), 1);
        return true;
      },
    };
    const processGuard = { restrict: () => {}, open: [] };
    Object.defineProperty(processGuard, 'open', { get: () => Object.freeze([...open]) });
    const launch = async () => {
      if (options.launch === 'hangs') return new Promise(() => {});
      open.push(child);
      if (options.launch === 'opens then hangs') return new Promise(() => {});
      return {
        close: async () => {
          events.push('close');
          if (open.includes(child)) open.splice(open.indexOf(child), 1);
        },
      };
    };
    const signals = new (require('node:events'))();
    return {
      events,
      child,
      signals,
      exitListeners: process.listenerCount('exit'),
      seams: { executablePath: EXE, processGuard, launch, closeTimeoutMs: 20, signals },
    };
  }

  /** A work that says which page it renders and then never settles, like a page that loops. */
  const hangsOn = page => async (_browser, progress) => {
    progress.doing = `rendering ${page}`;
    return new Promise(() => {});
  };

  it('Scenario: Given a work that never settles after the browser started when the deadline passes then the proof rejects naming the budget and the page, ends that exact browser once through its handle and leaves no listener behind', async () => {
    const { events, child, signals, exitListeners, seams } = watched({});
    await assert.rejects(
      withBrowser(hangsOn('local #workbench @1280'), { ...seams, deadlineMs: 50 }),
      error =>
        error.name === 'ProofStopped' &&
        /exceeded its time budget of 0\.05 s while rendering local #workbench @1280/.test(
          error.message,
        ) &&
        /ended through its handle: chrome-headless-shell \(pid 4343\)/.test(error.message),
    );
    assert.equal(child.killed, true);
    assert.deepEqual(
      events.filter(event => event.startsWith('kill')),
      ['kill SIGKILL'],
    );
    assert.equal(events.includes('unrelated killed'), false);
    assert.equal(process.listenerCount('exit'), exitListeners);
    for (const signal of SIGNALS) assert.equal(signals.listenerCount(signal), 0, signal);
  });

  it('Scenario: Given a browser that never answers at start, before or after its process started, when the deadline passes then the proof rejects saying it was starting the browser, and ends the process only when one was started', async () => {
    const before = watched({ launch: 'hangs' });
    await assert.rejects(
      withBrowser(hangsOn('never reached'), { ...before.seams, deadlineMs: 30 }),
      /exceeded its time budget of 0\.03 s while starting the browser.*none was open/,
    );
    assert.deepEqual(before.events, []);
    const after = watched({ launch: 'opens then hangs' });
    await assert.rejects(
      withBrowser(hangsOn('never reached'), { ...after.seams, deadlineMs: 30 }),
      /while starting the browser.*chrome-headless-shell \(pid 4343\)/,
    );
    assert.equal(after.child.killed, true);
    assert.equal(after.events.includes('unrelated killed'), false);
  });

  it('Scenario: Given a work that never settles when the run is interrupted by SIGINT, SIGTERM or SIGHUP then the proof rejects naming the signal and the page and ends its browser through its handle', async () => {
    for (const signal of SIGNALS) {
      const { child, signals, seams } = watched({});
      const running = withBrowser(hangsOn('login signed out @1280'), seams);
      await new Promise(resolve => setImmediate(resolve));
      signals.emit(signal, signal);
      await assert.rejects(
        running,
        new RegExp(`was interrupted by ${signal} while rendering login signed out @1280`),
      );
      assert.equal(child.killed, true, signal);
      for (const name of SIGNALS) assert.equal(signals.listenerCount(name), 0, name);
    }
  });

  it('Scenario: Given a work that finishes before the deadline when the proof runs then nothing is ended, the result is returned and the timer is cleared', async () => {
    const { events, child, seams } = watched({});
    const started = Date.now();
    const result = await withBrowser(async () => ({ processes: [] }), {
      ...seams,
      deadlineMs: 60_000,
    });
    assert.deepEqual(result, { processes: [] });
    assert.equal(child.killed, false);
    assert.deepEqual(events, ['close']);
    assert.ok(Date.now() - started < 30_000);
  });

  it('Scenario: Given the command line budget when the proof chooses its deadline then it is the budget plus the margin for the last render and comparison', () => {
    assert.equal(deadlineFor(600), (600 + 120) * 1000);
    assert.equal(deadlineFor(1), 121_000);
  });

  it('Scenario: Given the proof deadline for --budget 600 when the watchdog stops the run then its message names the budget and the margin, not their sum as if it were the budget', async () => {
    assert.equal(deadlineLabel(600), '--budget 600 s + 120 s');
    const { seams } = watched({});
    await assert.rejects(
      withBrowser(hangsOn('local #workbench @1280'), {
        ...seams,
        deadlineMs: 30,
        deadlineLabel: deadlineLabel(600),
      }),
      error =>
        /exceeded its time budget of --budget 600 s \+ 120 s while rendering local #workbench @1280/.test(
          error.message,
        ) && !/720 s/.test(error.message),
    );
  });
});
