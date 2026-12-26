'use strict';

// The docs-site scripts are bound to ../../marketing next to their own file, so each scenario
// copies the real script bytes and navigation.cjs into a temporary docs-site/ beside a synthetic
// marketing/ tree. No server listens and no request leaves the process.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Writable } = require('node:stream');
const { describe, it } = require('node:test');

const DOCS_SITE = path.join(__dirname, '..', '..', 'docs-site');
const ROOT_FILES = [
  'index.html',
  'styles.css',
  'assets/mark.svg',
  'robots.txt',
  'sitemap.xml',
  'why/index.html',
  'capabilities/index.html',
  'faq/index.html',
  'contact/index.html',
  'contribute/index.html',
  'assets/why/decision-problem.png',
  'assets/why/trust-boundaries.png',
  'assets/blog/product-tour-map.svg',
  'assets/blog/ai-red-teaming-one-channel.svg',
  'assets/blog/chain-medium-low-critical.svg',
  'assets/blog/chain-priority-matrix.svg',
  'assets/blog/chain-analyst-flow.svg',
  'assets/authors/amelio-wright.jpg',
  'assets/blog/react2shell-attack-path.svg',
  'assets/blog/php2shell-attack-path.svg',
  'assets/blog/detect-2shell-fleet-flow.svg',
];
const CSP = "default-src 'self'; script-src 'self'; frame-ancestors 'none'";
const CSP_LINE = `Header always set Content-Security-Policy "${CSP}"\n`;

function site(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-tooling-docs-'));
  const options = { recursive: true, force: true, maxRetries: 20, retryDelay: 250 };
  const scripts = path.join(base, 'docs-site', 'scripts');
  const navigation = path.join(base, 'docs-site', 'navigation.cjs');
  fs.mkdirSync(scripts, { recursive: true });
  fs.copyFileSync(path.join(DOCS_SITE, 'navigation.cjs'), navigation);
  const loaded = [];
  const write = (relative, value) => {
    const target = path.join(base, ...relative.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, value);
    return target;
  };
  const script = name => {
    const target = path.join(scripts, name);
    fs.copyFileSync(path.join(DOCS_SITE, 'scripts', name), target);
    return target;
  };
  const load = name => {
    const target = script(name);
    loaded.push(target, navigation);
    return require(target);
  };
  t.after(() => {
    for (const file of loaded) delete require.cache[file];
    fs.rmSync(base, options);
  });
  return { base, write, script, load, marketing: path.join(base, 'marketing') };
}

const sha = text => `'sha256-${crypto.createHash('sha256').update(text).digest('base64')}'`;

describe('Feature: the documentation site publishes a guide as it is written', () => {
  const { markdown } = require(path.join(DOCS_SITE, 'docusaurus.config.js'));
  const { publishedIds } = require(path.join(DOCS_SITE, 'navigation.cjs'));
  const fileOf = id => path.join(DOCS_SITE, '..', 'docs', `${id}.md`);

  it('Scenario: Given a code block with a comment that names a <placeholder>, when the guide is read, then the comment keeps it', () => {
    const fileContent = '# Guide\n\n```sh\n#  Review <path>\n```\n';
    const read = markdown.preprocessor({ filePath: fileOf('index'), fileContent });
    assert.equal(read, fileContent);
  });

  it('Scenario: Given each published guide without a title of its own, when the site reads it, then its title is its first heading, which holds no tag', async () => {
    for (const id of publishedIds) {
      const content = fs.readFileSync(fileOf(id), 'utf8').replaceAll('\r\n', '\n');
      if (/^---\n(?:.+\n)*?title: /.test(content)) continue;
      const { frontMatter } = await markdown.parseFrontMatter({
        filePath: fileOf(id),
        defaultParseFrontMatter: async () => ({ frontMatter: {}, content }),
      });
      assert.ok(content.includes(`# ${frontMatter.title}\n`), id);
      // Nothing cleans a heading: a tag in one would show as text in the page title and sidebar.
      assert.doesNotMatch(frontMatter.title, /</, id);
    }
  });
});

describe('Feature: documentation CSP and retired routes in .htaccess', () => {
  function build(t) {
    const fixture = site(t);
    const index =
      '<script>boot()</script><script src="/docs/a.js"></script>' +
      '<script type="application/ld+json">{"a":1}</script>';
    fixture.write('marketing/docs/index.html', index);
    const guide = '<script>\n  guide();\n</script><script> </script>';
    fixture.write('marketing/docs/guide/index.html', guide);
    fixture.load('headers.cjs');
    return fs.readFileSync(path.join(fixture.marketing, 'docs', '.htaccess'), 'utf8');
  }

  it(
    'Scenario: Given inline scripts when headers build' +
      ' then script-src lists only their hashes',
    t => {
      const htaccess = build(t);
      const policy = /Header always set Content-Security-Policy "([^"]+)"/.exec(htaccess)[1];
      const scriptSrc = /script-src ([^;]+);/.exec(policy)[1].split(' ');

      const expected = [sha('boot()'), sha('{"a":1}'), sha('\n  guide();\n')];
      assert.deepEqual(scriptSrc.slice(1).sort(), expected.sort());
      assert.equal(scriptSrc[0], "'self'");
      assert.match(policy, /frame-ancestors 'none'/);
      assert.match(policy, /base-uri 'self'/);
      assert.doesNotMatch(policy, /unsafe-eval|script-src[^;]*unsafe-inline/);
      assert.match(htaccess, /^Options -Indexes$/m);
    },
  );

  it(
    'Scenario: Given retired routes when headers build' + ' then gone and moved rules are written',
    t => {
      const htaccess = build(t);
      const { retired } = require(path.join(DOCS_SITE, 'navigation.cjs'));
      const rules = htaccess.split('\n').filter(line => line.startsWith('RewriteRule '));

      assert.equal(rules.length, retired.length);
      assert.ok(rules.includes('RewriteRule ^architecture(?:/.*)?$ - [G,L]'));
      const moved = 'RewriteRule ^security-platform(?:/.*)?$ /docs/security-scanner/ [R=301,L]';
      assert.ok(rules.includes(moved));
      assert.ok(
        rules.includes('RewriteRule ^detect-2shell(?:/.*)?$ /docs/detect-xshell/ [R=301,L]'),
      );
    },
  );
});

class FakeResponse extends Writable {
  constructor() {
    super();
    this.chunks = [];
    this.headers = {};
    this.statusCode = 200;
  }
  _write(chunk, _encoding, callback) {
    this.chunks.push(Buffer.from(chunk));
    callback();
  }
  writeHead(status, headers = {}) {
    this.statusCode = status;
    for (const [key, value] of Object.entries(headers)) this.headers[key.toLowerCase()] = value;
    return this;
  }
  setHeader(key, value) {
    this.headers[key.toLowerCase()] = value;
  }
}

function get(handler, url) {
  return new Promise((resolve, reject) => {
    const response = new FakeResponse();
    response.on('finish', () =>
      resolve({
        status: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(response.chunks).toString('utf8'),
      }),
    );
    response.on('error', reject);
    handler({ url }, response);
  });
}

describe('Feature: local preview server stays inside marketing/', () => {
  function preview(t) {
    const fixture = site(t);
    fixture.write('marketing/index.html', 'home');
    fixture.write('marketing/docs/index.html', 'docs home');
    fixture.write('marketing/docs/.htaccess', CSP_LINE);
    fixture.write('marketing/.env', 'SECRET=1');
    fixture.write('marketing/.private/notes.txt', 'private notes');
    fixture.write('secret.txt', 'outside');
    fixture.write('marketing-evil/x.txt', 'sibling');
    const server = fixture.load('preview.cjs').createPreviewServer();
    return server.listeners('request')[0];
  }

  it('Scenario: Given a docs page when served then it carries the built CSP', async t => {
    const handler = preview(t);

    const docs = await get(handler, '/docs/');
    const home = await get(handler, '/');

    assert.equal(docs.status, 200);
    assert.equal(docs.body, 'docs home');
    assert.equal(docs.headers['content-security-policy'], CSP);
    assert.equal(home.body, 'home');
    assert.equal(home.headers['content-security-policy'], undefined);
  });

  const escapes = [
    '/..%2fsecret.txt',
    '/..%2fmarketing-evil%2fx.txt',
    '/docs/..%2f..%2fsecret.txt',
  ];
  for (const url of escapes) {
    it(`Scenario: Given ${url} when requested then the preview refuses with 403`, async t => {
      const response = await get(preview(t), url);

      assert.equal(response.status, 403);
      assert.equal(response.body, '');
    });
  }

  for (const url of ['/.env', '/docs/.htaccess']) {
    it(`Scenario: Given the dotfile ${url} when requested then it is not found`, async t => {
      const response = await get(preview(t), url);

      assert.equal(response.status, 404);
    });
  }

  // Every path segment is checked, so nothing inside a dot-directory is served however the
  // request spells the path.
  const dotDirectoryPaths = [
    '/.private/notes.txt',
    '/%2eprivate/notes.txt',
    '/.private%2fnotes.txt',
    '/.private%5cnotes.txt',
    '/docs/..%2f.private%2fnotes.txt',
    '/.private/',
    '/docs/..%2findex.html',
  ];
  for (const url of dotDirectoryPaths) {
    it(`Scenario: Given ${url} with a dot-segment when requested then it is not found`, async t => {
      const response = await get(preview(t), url);

      assert.equal(response.status, 404);
      assert.ok(!response.body.includes('private notes'));
    });
  }

  it('Scenario: Given retired routes when requested then they answer 410 or 301', async t => {
    const handler = preview(t);

    const gone = await get(handler, '/docs/architecture');
    const deep = await get(handler, '/docs/architecture/deep/page');
    const moved = await get(handler, '/docs/security-platform/');
    const similar = await get(handler, '/docs/architecture-notes');

    assert.equal(gone.status, 410);
    assert.equal(gone.body, 'This page is no longer published. Visit /docs/ for user guides.');
    assert.equal(deep.status, 410);
    assert.equal(moved.status, 301);
    assert.equal(moved.headers.location, '/docs/security-scanner/');
    assert.equal(similar.status, 404);
  });
});

describe('Feature: publication verifier refuses unsafe bases and unexpected builds', () => {
  function runCli(t, args, env = {}) {
    const fixture = site(t);
    fs.mkdirSync(fixture.marketing);
    const script = fixture.script('verify-published.cjs');
    // A guard: should a refactor reach the network, the request fails instead of leaving the host.
    const stub = "globalThis.fetch = async () => { throw new Error('offline'); };\n";
    const offline = fixture.write('offline.cjs', stub);
    const childEnv = { ...process.env, ...env };
    if (!('GITHUB_SHA' in env)) delete childEnv.GITHUB_SHA;
    const options = {
      env: childEnv,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 30_000,
    };
    try {
      execFileSync(process.execPath, ['--require', offline, script, ...args], options);
      return { status: 0 };
    } catch (error) {
      return { status: error.status, stdout: error.stdout, report: JSON.parse(error.stderr) };
    }
  }

  const https = 'Use HTTPS, or HTTP on loopback for a local preview';
  const origin = 'Base must be an origin without credentials, path, query, or fragment';
  const usage = 'Usage: node verify-published.cjs [--base=http://127.0.0.1:8088]';
  for (const [args, reason] of [
    [['--base=http://example.com'], https],
    [['--base=http://localhost.example.com'], https],
    [['--base=https://user:pw@example.com'], origin],
    [['--base=https://example.com/docs/'], origin],
    [['--base=https://example.com/?a=1'], origin],
    [['--base=not a url'], 'Supply a valid site origin'],
    [['--base=https://a.example', '--base=https://b.example'], usage],
  ]) {
    it(`Scenario: Given ${args.join(' ')} when the verifier starts then it refuses`, t => {
      const result = runCli(t, args);

      assert.equal(result.status, 1);
      assert.equal(result.stdout, '');
      assert.deepEqual(result.report, { status: 'failed', reason });
    });
  }

  it('Scenario: Given a GITHUB_SHA that is not a commit when started then it refuses', t => {
    const result = runCli(t, [], { GITHUB_SHA: 'main' });

    const reason = 'GITHUB_SHA must identify the deployed commit';
    assert.deepEqual(result.report, { status: 'failed', reason });
  });

  it('Scenario: Given loopback HTTP when started then the base is accepted', t => {
    const result = runCli(t, ['--base=http://127.0.0.1:8088']);

    const reason = 'Could not inspect the built website';
    assert.deepEqual(result.report, { status: 'failed', reason });
  });

  const assets = '<script src="/docs/app.js"></script><link rel="stylesheet" href="/docs/s.css">';
  function built(t, docsIndex = assets) {
    const fixture = site(t);
    for (const name of ROOT_FILES) fixture.write(`marketing/${name}`, `root ${name}`);
    fixture.write('marketing/docs/.htaccess', CSP_LINE);
    fixture.write('marketing/docs/index.html', docsIndex);
    fixture.write('marketing/docs/app.js', 'app');
    fixture.write('marketing/docs/s.css', 'css');
    return fixture;
  }
  const base = new URL('http://127.0.0.1:8088');

  it(
    'Scenario: Given a clean build when targets are collected' +
      ' then CSP and retired routes are expected',
    t => {
      const fixture = built(t);
      const { collectTargets } = fixture.load('verify-published.cjs');

      const targets = collectTargets(base);
      const byResource = new Map(targets.map(target => [target.resource, target]));

      assert.equal(byResource.get('/docs/').csp, CSP);
      assert.equal(byResource.get('/docs/app.js').kind, 'asset');
      assert.equal(byResource.get('/docs/architecture/').status, 410);
      const moved = byResource.get('/docs/security-platform');
      assert.equal(moved.status, 301);
      assert.equal(moved.destination.href, 'http://127.0.0.1:8088/docs/security-scanner/');
      // The blog moved to another site: old posts, their files and the index redirect there, not to this base.
      for (const [from, to] of [
        ['/blog/', 'https://ameli0xaiconsulting.com/blog/'],
        [
          '/blog/react2shell-fleet-scanning',
          'https://ameli0xaiconsulting.com/blog/2shell-code-scanning/',
        ],
        ['/blog/sample-report/index.html', 'https://ameli0xaiconsulting.com/blog/sample-report/'],
        [
          '/blog/sample-report/page-1.png',
          'https://ameli0xaiconsulting.com/blog/sample-report/page-1.png',
        ],
      ]) {
        assert.equal(byResource.get(from).status, 301);
        assert.equal(byResource.get(from).destination.href, to);
      }
      assert.equal(byResource.get('/blog/sample-report/page-1.png/'), undefined);
    },
  );

  for (const [name, docsIndex, message] of [
    [
      'a cross-origin script',
      '<script src="https://cdn.example.com/x.js"></script>',
      'A documentation script or stylesheet points outside the published site',
    ],
    [
      'an asset path that climbs out',
      '<script src="/..%2f..%2fsecret.js"></script>',
      'Referenced file escapes the built website',
    ],
  ]) {
    it(`Scenario: Given ${name} when targets are collected then it refuses`, t => {
      const fixture = built(t, docsIndex);
      fixture.write('secret.js', 'outside');
      const { collectTargets } = fixture.load('verify-published.cjs');

      assert.throws(() => collectTargets(base), { message });
    });
  }

  it('Scenario: Given a retired page left in the build when collected then it refuses', t => {
    const fixture = built(t);
    fixture.write('marketing/docs/architecture/index.html', 'old');
    const { collectTargets } = fixture.load('verify-published.cjs');

    const message = 'A retired page remains in the local build';
    assert.throws(() => collectTargets(base), { message });
  });

  it('Scenario: Given two CSP headers when collected then it refuses', t => {
    const fixture = built(t);
    fixture.write('marketing/docs/.htaccess', CSP_LINE + CSP_LINE);
    const { collectTargets } = fixture.load('verify-published.cjs');

    const message = 'Expected exactly one built documentation CSP';
    assert.throws(() => collectTargets(base), { message });
  });

  it('Scenario: Given a symlinked page when collected then it refuses', t => {
    const fixture = built(t);
    const link = path.join(fixture.marketing, 'docs', 'link.html');
    try {
      fs.symlinkSync(path.join(fixture.marketing, 'docs', 'index.html'), link);
    } catch (error) {
      t.skip(`symbolic links are unavailable on this system (${error.code})`);
      return;
    }
    const { collectTargets } = fixture.load('verify-published.cjs');

    const message = 'Unexpected link in the built documentation';
    assert.throws(() => collectTargets(base), { message });
  });

  it('Scenario: Given a referenced asset that is a directory when collected then it refuses', t => {
    const fixture = built(t, '<script src="/docs/bundle"></script>');
    fs.mkdirSync(path.join(fixture.marketing, 'docs', 'bundle'));
    const { collectTargets } = fixture.load('verify-published.cjs');

    const message = 'Expected a regular built website file';
    assert.throws(() => collectTargets(base), { message });
  });

  // The asset sits outside docs/ so that htmlFiles' own link check does not answer first.
  for (const [name, relative, docsIndex] of [
    ['a root file', 'robots.txt', undefined],
    ['a referenced asset', 'shared/app.js', '<script src="/shared/app.js"></script>'],
  ]) {
    it(`Scenario: Given ${name} symlinked outside the site when collected then it refuses`, t => {
      const fixture = built(t, docsIndex);
      const outside = fixture.write('outside.txt', 'outside');
      const link = path.join(fixture.marketing, ...relative.split('/'));
      fs.mkdirSync(path.dirname(link), { recursive: true });
      fs.rmSync(link, { force: true });
      try {
        fs.symlinkSync(outside, link);
      } catch (error) {
        t.skip(`symbolic links are unavailable on this system (${error.code})`);
        return;
      }
      const { collectTargets } = fixture.load('verify-published.cjs');

      const message = 'Expected a regular built website file';
      assert.throws(() => collectTargets(base), { message });
    });
  }

  it(
    'Scenario: Given a root file reached through a linked directory' +
      ' when collected then it refuses',
    t => {
      const fixture = built(t);
      const linked = path.join(fixture.marketing, 'assets');
      const outside = path.join(fixture.base, 'outside-assets');
      fs.cpSync(linked, outside, { recursive: true });
      fs.rmSync(linked, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
      try {
        // A junction needs no privilege on Windows; the type is ignored elsewhere.
        fs.symlinkSync(outside, linked, 'junction');
      } catch (error) {
        t.skip(`directory links are unavailable on this system (${error.code})`);
        return;
      }
      const { collectTargets } = fixture.load('verify-published.cjs');

      const message = 'Expected a regular built website file';
      assert.throws(() => collectTargets(base), { message });
    },
  );
});

describe('Feature: publication verifier compares exact bytes and headers', () => {
  function withFetch(t, respond) {
    const original = globalThis.fetch;
    const seen = [];
    globalThis.fetch = async (url, options) => {
      seen.push({ url: String(url), options });
      return respond();
    };
    t.after(() => {
      globalThis.fetch = original;
    });
    return seen;
  }
  function verifier(t) {
    return site(t).load('verify-published.cjs').verifyTarget;
  }
  const base = new URL('https://threatlint.dev');
  const deployment = '0123456789abcdef0123456789abcdef01234567';
  const page = { resource: '/docs/', kind: 'docs', expected: Buffer.from('built'), csp: CSP };
  const headers = { 'content-security-policy': CSP };
  const differ = 'Published bytes differ from the built source';

  it(
    'Scenario: Given a matching page when verified' + ' then the request is uncached and manual',
    async t => {
      const verifyTarget = verifier(t);
      const seen = withFetch(t, () => new Response('built', { status: 200, headers }));

      await verifyTarget(page, base, deployment);

      assert.equal(seen[0].url, `https://threatlint.dev/docs/?deployment=${deployment}`);
      assert.equal(seen[0].options.redirect, 'manual');
      assert.deepEqual(seen[0].options.headers, {
        'Cache-Control': 'no-cache',
        Pragma: 'no-cache',
      });
      assert.ok(seen[0].options.signal instanceof AbortSignal);
    },
  );

  const otherPolicy = { 'content-security-policy': 'default-src *' };
  for (const [name, respond, message] of [
    ['different bytes', () => new Response('BUILT', { headers }), differ],
    ['extra bytes', () => new Response('built!', { headers }), differ],
    [
      'another CSP',
      () => new Response('built', { headers: otherPolicy }),
      'Published documentation CSP differs from the built policy',
    ],
    [
      'another status',
      () => new Response('built', { status: 404, headers }),
      'Expected HTTP 200, received 404',
    ],
  ]) {
    it(`Scenario: Given ${name} when a page is verified then it fails`, async t => {
      const verifyTarget = verifier(t);
      withFetch(t, respond);

      await assert.rejects(verifyTarget(page, base, deployment), { message });
    });
  }

  for (const [location, outcome] of [
    ['https://ameli0xaiconsulting.com/blog/product-tour/', 'passes'],
    ['/blog/product-tour/', 'fails'],
    ['https://evil.example/blog/product-tour/', 'fails'],
  ]) {
    it(`Scenario: Given a moved blog post redirected to ${location} when verified then it ${outcome}`, async t => {
      const verifyTarget = verifier(t);
      const target = {
        resource: '/blog/product-tour/',
        kind: 'moved',
        status: 301,
        destination: new URL('https://ameli0xaiconsulting.com/blog/product-tour/'),
      };
      withFetch(t, () => new Response(null, { status: 301, headers: { location } }));

      const verified = verifyTarget(target, base, deployment);
      if (outcome === 'passes') await verified;
      else {
        const message = 'Retired-page redirect has an unexpected destination';
        await assert.rejects(verified, { message });
      }
    });
  }

  it(
    'Scenario: Given a retired redirect to another origin' + ' when verified then it fails',
    async t => {
      const verifyTarget = verifier(t);
      const target = {
        resource: '/docs/security-platform',
        kind: 'retired',
        status: 301,
        destination: new URL('/docs/security-scanner/', base),
      };
      const location = 'https://evil.example/docs/security-scanner/';
      withFetch(t, () => new Response(null, { status: 301, headers: { location } }));

      const message = 'Retired-page redirect has an unexpected destination';
      await assert.rejects(verifyTarget(target, base, deployment), { message });
    },
  );
});

describe('Feature: the documentation search index', () => {
  const headingId = heading => {
    const [, text, id] = /^(.*?)\s*(?:\{#([\w-]+)\})?$/.exec(heading);
    return { text, id };
  };
  const createSlugger = () => ({ slug: text => text.toLowerCase().replace(/[^\w-]+/g, '-') });
  const PAGE = [
    '---',
    'title: Connect',
    '---',
    '<!-- Generated: do not edit. -->',
    '# Connect a client',
    '<!-- A note',
    '## Not a heading',
    'for writers -->',
    ':::info At a glance',
    '- **What:** see [`threatlint install`](setup.md) &lt;here&gt;',
    ':::',
    '## 1. Start it {#start}',
    '',
    '| Tool | Use |',
    '| --- | --- |',
    '| `start_scan` | **Runs** a scan |',
    '',
    '```bash',
    '# not a heading',
    'claude update',
    '<!-- kept -->',
    '```',
    '```json',
    '{"left":"out"}',
    '```',
    'Replies start with `<!-- report` or `<!-- chat -->`.',
  ].join('\r\n');

  it('Scenario: Given a page, when it is indexed, then each section has its own link and plain text, with commands and without JSON or comments', t => {
    const { base, write, load, marketing } = site(t);
    const file = write('docs/connect.md', PAGE);
    write('marketing/docs/connect/index.html', '<h1>Connect a client</h1><h2 id="start">');
    const { writeSearchIndex } = load('search-index.cjs');
    const outDir = path.join(marketing, 'docs');
    const docs = [{ title: 'Connect a client', permalink: '/docs/connect', file }];
    writeSearchIndex({ docs, outDir, baseUrl: '/docs/', createSlugger, headingId });
    assert.ok(file.startsWith(base));
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(outDir, 'search-index.json'), 'utf8')), [
      {
        id: 0,
        url: '/docs/connect',
        page: 'Connect a client',
        heading: '',
        text: 'At a glance What: see threatlint install <here>',
      },
      {
        id: 1,
        url: '/docs/connect#start',
        page: 'Connect a client',
        heading: '1. Start it',
        text: 'Tool Use start_scan Runs a scan # not a heading claude update <!-- kept --> Replies start with <!-- report or <!-- chat -->.',
      },
    ]);
  });

  it('Scenario: Given a heading that the built page does not have, when the index is written, then the build fails', t => {
    const { write, load, marketing } = site(t);
    const file = write('docs/connect.md', PAGE);
    write('marketing/docs/connect/index.html', '<h2 id="other">');
    const { writeSearchIndex } = load('search-index.cjs');
    assert.throws(
      () =>
        writeSearchIndex({
          docs: [{ title: 'Connect a client', permalink: '/docs/connect', file }],
          outDir: path.join(marketing, 'docs'),
          baseUrl: '/docs/',
          createSlugger,
          headingId,
        }),
      /\/docs\/connect has no heading #start/,
    );
  });
});
