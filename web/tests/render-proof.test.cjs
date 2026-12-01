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
const fixtures = require('./helpers/render-proof/fixtures.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');

const ORIGIN = site.ORIGIN;

function temporary(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function git(cwd, args) {
  return execFileSync(
    'git',
    ['-c', 'user.name=render-proof', '-c', 'user.email=render-proof@example.invalid', ...args],
    { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  );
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
        error instanceof site.BaselineUnreadable &&
        /The baseline commit 'HEAD~1' cannot be read: git does not have it here/.test(
          error.message,
        ),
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
