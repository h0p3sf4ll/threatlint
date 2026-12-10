'use strict';

// docs-site/scripts/blog-archive.cjs builds the blog index, its filter rules and the sitemap entries from
// marketing/blog/posts.json. Each scenario runs it against a synthetic marketing/ tree in a temporary folder; the last
// one checks the real site is in step with its posts.json.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const archive = require('../../docs-site/scripts/blog-archive.cjs');

const TYPES = { 'security-briefing': 'Security briefing', 'product-tour': 'Product tour' };
const AUTHORS = { 'pat-lee': { name: 'Pat Lee', avatar: '/assets/pat.jpg' } };

function entry(slug, date, type = 'security-briefing', extra = {}) {
  return {
    slug,
    date,
    type,
    author: 'pat-lee',
    readMinutes: 4,
    title: `Title of ${slug}`,
    summary: `Summary of ${slug}.`,
    image: { src: '/assets/cover.svg', width: 960, height: 360 },
    ...extra,
  };
}

function page(post, overrides = {}) {
  const value = {
    ...post,
    label: TYPES[post.type],
    author: AUTHORS[post.author]?.name,
    ...overrides,
  };
  const escape = text =>
    String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
  return [
    '<!doctype html><html><head>',
    `<meta name="author" content="${escape(value.author)}">`,
    `<meta property="og:title" content="${escape(value.title)}">`,
    `<meta property="article:published_time" content="${value.date}">`,
    `<link rel="canonical" href="https://threatlint.dev/blog/${post.slug}/">`,
    '</head><body><main><article>',
    '<header class="post-header">',
    `<div class="section-kicker">${value.label.toUpperCase()} · TOPIC</div>`,
    `<h1>${escape(value.title)}</h1>`,
    `<span class="byline-meta"><time datetime="${value.date}">Some day</time> · ${value.readMinutes} min read</span>`,
    '</header></article></main></body></html>',
  ].join('\n');
}

function site(t, posts, { pages = posts } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-blog-archive-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const write = (relative, text) => {
    const file = path.join(root, ...relative.split('/'));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  };
  write(
    'blog/index.html',
    '<main class="blog-index">\n    <h1>Blog</h1>\n    <!-- blog-archive:start -->\n    <!-- blog-archive:end -->\n  </main>\n',
  );
  write('blog/blog.css', '.post{}\n/* blog-archive:start */\n/* blog-archive:end */\n');
  write(
    'sitemap.xml',
    '<urlset>\n  <url><loc>https://threatlint.dev/</loc></url>\n  <!-- blog-archive:start -->\n  <!-- blog-archive:end -->\n</urlset>',
  );
  write('assets/cover.svg', '<svg/>');
  write('assets/pat.jpg', 'jpg');
  write('blog/posts.json', JSON.stringify({ types: TYPES, authors: AUTHORS, posts }, null, 2));
  for (const post of pages) write(`blog/${post.slug}/index.html`, page(post));
  return {
    root,
    write,
    read: relative => fs.readFileSync(path.join(root, ...relative.split('/')), 'utf8'),
  };
}

/** Run the script quietly; return its exit code and what it printed. */
function run(t, root, ...argv) {
  const printed = [];
  t.mock.method(console, 'log', message => printed.push(message));
  t.mock.method(console, 'error', message => printed.push(message));
  const code = archive.main(argv, root);
  t.mock.restoreAll();
  return { code, output: printed.join('\n') };
}

describe('Feature: the blog index is built from posts.json', () => {
  const posts = [
    entry('older-briefing', '2026-11-03'),
    entry('newest-briefing', '2026-12-02'),
    entry('tour', '2026-11-20', 'product-tour', {
      image: { src: '/assets/cover.svg', width: 1020, height: 1320, cover: true },
    }),
  ];

  it('Scenario: Given posts in two months when written then cards are grouped by month, newest first', t => {
    const fixture = site(t, posts);

    const { code } = run(t, fixture.root);
    const html = fixture.read('blog/index.html');

    assert.equal(code, 0);
    const order = [
      '<section class="month-group has-security-briefing" id="month-2026-12"',
      'href="/blog/newest-briefing/"',
      'id="month-2026-11"',
      'href="/blog/tour/"',
      'href="/blog/older-briefing/"',
    ].map(needle => html.indexOf(needle));
    assert.ok(order.every(index => index > 0));
    assert.deepEqual(
      [...order].sort((a, b) => a - b),
      order,
    );
    assert.match(html, /<span>December 2026<\/span><small>1 post<\/small>/);
    assert.match(html, /<span>November 2026<\/span><small>2 posts<\/small>/);
    assert.match(
      html,
      /class="month-group has-product-tour has-security-briefing" id="month-2026-11"/,
    );
    assert.match(html, /<option value="2026-11">November 2026 \(2\)<\/option>/);
    assert.match(
      html,
      /id="type-product-tour">\s*<label for="type-product-tour">Product tour <span class="blog-filter-count">1<\/span>/,
    );
    assert.match(html, /SECURITY BRIEFING · <time datetime="2026-12-02">DEC 2, 2026<\/time>/);
    assert.match(html, /width="1020" height="1320" alt="" class="post-card-cover">/);
    assert.match(html, /of 3 posts<\/p>/);
    assert.ok(
      html.startsWith(
        '<main class="blog-index">\n    <h1>Blog</h1>\n    <!-- blog-archive:start: generated',
      ),
    );
    assert.ok(html.endsWith('    <!-- blog-archive:end -->\n  </main>\n'));
  });

  it('Scenario: Given the archive when written then the sitemap lists every post newest first', t => {
    const fixture = site(t, posts);

    run(t, fixture.root);
    const urls = [
      ...fixture.read('sitemap.xml').matchAll(/blog\/([^/]+)\/<\/loc><lastmod>([^<]+)</g),
    ];

    assert.deepEqual(
      urls.map(([, slug, date]) => `${slug} ${date}`),
      ['newest-briefing 2026-12-02', 'tour 2026-11-20', 'older-briefing 2026-11-03'],
    );
    assert.match(fixture.read('sitemap.xml'), /<url><loc>https:\/\/threatlint.dev\/<\/loc><\/url>/);
  });

  it('Scenario: Given types and months when written then each gets a filter rule and only empty pairs show the notice', t => {
    const fixture = site(t, posts);

    run(t, fixture.root);
    const css = fixture.read('blog/blog.css');

    assert.ok(css.startsWith('.post{}\n/* blog-archive:start: generated'));
    for (const slug of ['security-briefing', 'product-tour']) {
      assert.ok(
        css.includes(`.blog-index:has(#type-${slug}:checked) .post-card:not(.type-${slug})`),
      );
      assert.ok(
        css.includes(`.blog-index:has(#type-${slug}:checked) .month-group:not(.has-${slug})`),
      );
    }
    for (const key of ['2026-12', '2026-11']) {
      assert.ok(css.includes(`[value="${key}"]:checked) .month-group:not(#month-${key})`));
    }
    const empty = css.split('\n').filter(line => line.includes('.blog-empty'));
    assert.deepEqual(empty, [
      '.blog-index:has(#type-product-tour:checked):has(#blog-month [value="2026-12"]:checked) .blog-empty{display:block}',
    ]);
  });

  it('Scenario: Given a title with markup characters when written then the card escapes it', t => {
    const post = entry('escapes', '2026-12-01', 'security-briefing', {
      title: 'Fix <script> & "quotes"',
    });
    const fixture = site(t, [post]);

    const { code } = run(t, fixture.root);

    assert.equal(code, 0);
    assert.ok(
      fixture
        .read('blog/index.html')
        .includes('<h3>Fix &lt;script&gt; &amp; &quot;quotes&quot;</h3>'),
    );
  });

  it('Scenario: Given a written archive when checked then it passes, and writing again changes nothing', t => {
    const fixture = site(t, posts);
    run(t, fixture.root);
    const before = fixture.read('blog/index.html');

    const check = run(t, fixture.root, '--check');
    run(t, fixture.root);

    assert.equal(check.code, 0);
    assert.match(check.output, /Checked the blog archive: 3 posts in 2 months/);
    assert.equal(fixture.read('blog/index.html'), before);
  });
});

describe('Feature: --check refuses an archive that has drifted from its posts', () => {
  it('Scenario: Given a hand-edited index when checked then it names the stale file and writes nothing', t => {
    const fixture = site(t, [entry('one', '2026-12-01')]);
    run(t, fixture.root);
    const edited = fixture.read('blog/index.html').replace('Title of one', 'Hand edit');
    fixture.write('blog/index.html', edited);

    const { code, output } = run(t, fixture.root, '--check');

    assert.equal(code, 1);
    assert.match(
      output,
      /out of date in marketing\/blog\/index\.html\. Run: node docs-site\/scripts\/blog-archive\.cjs/,
    );
    assert.equal(fixture.read('blog/index.html'), edited);
  });

  it('Scenario: Given a page whose date and read time disagree with posts.json when checked then both are named', t => {
    const post = entry('drifted', '2026-12-01');
    const fixture = site(t, [post]);
    fixture.write('blog/drifted/index.html', page(post, { date: '2026-12-09', readMinutes: 6 }));

    const { code, output } = run(t, fixture.root, '--check');

    assert.equal(code, 1);
    assert.match(
      output,
      /blog\/drifted\/index\.html: article:published_time is "2026-12-09", posts\.json says "2026-12-01"/,
    );
    assert.match(
      output,
      /blog\/drifted\/index\.html: the byline read time is 6, posts\.json says 4/,
    );
  });

  it('Scenario: Given a page whose kicker names another type when checked then the type is named', t => {
    const post = entry('typed', '2026-12-01');
    const fixture = site(t, [post]);
    fixture.write('blog/typed/index.html', page(post, { label: 'Product tour' }));

    const { code, output } = run(t, fixture.root, '--check');

    assert.equal(code, 1);
    assert.match(output, /the kicker type is "PRODUCT TOUR", posts\.json says "SECURITY BRIEFING"/);
  });

  it('Scenario: Given a post folder with no entry when checked then the folder is named', t => {
    const fixture = site(t, [entry('listed', '2026-12-01')], {
      pages: [entry('listed', '2026-12-01'), entry('forgotten', '2026-12-03')],
    });

    const { code, output } = run(t, fixture.root, '--check');

    assert.equal(code, 1);
    assert.match(output, /marketing\/blog\/forgotten\/ has no entry in posts\.json/);
  });

  const malformed = [
    [
      'an unknown type',
      { type: 'opinion' },
      /has type "opinion"; use one of security-briefing, product-tour/,
    ],
    ['an impossible date', { date: '2026-02-30' }, /needs a "date" written YYYY-MM-DD/],
    [
      'a missing image',
      { image: { src: '/assets/none.svg', width: 1, height: 1 } },
      /"src" is a file in marketing/,
    ],
    [
      'an image outside the site',
      { image: { src: '/../secret.svg', width: 1, height: 1 } },
      /"src" is a file in marketing/,
    ],
    ['a fractional read time', { readMinutes: 2.5 }, /needs "readMinutes" as a whole number/],
  ];
  for (const [name, change, message] of malformed) {
    it(`Scenario: Given an entry with ${name} when checked then it is refused`, t => {
      const post = entry('bad', '2026-12-01', 'security-briefing', change);
      const fixture = site(t, [post], { pages: [entry('bad', '2026-12-01')] });

      const { code, output } = run(t, fixture.root, '--check');

      assert.equal(code, 1);
      assert.match(output, message);
    });
  }

  it('Scenario: Given a file without its markers when written then it is refused and nothing is written', t => {
    const fixture = site(t, [entry('one', '2026-12-01')]);
    fixture.write('sitemap.xml', '<urlset></urlset>');
    const index = fixture.read('blog/index.html');

    const { code, output } = run(t, fixture.root);

    assert.equal(code, 1);
    assert.match(
      output,
      /marketing\/sitemap\.xml needs exactly one "<!-- blog-archive:start" line/,
    );
    assert.equal(fixture.read('sitemap.xml'), '<urlset></urlset>');
    assert.equal(fixture.read('blog/index.html'), index);
  });
});

describe('Feature: the published blog is in step with posts.json', () => {
  it('Scenario: Given the repository when checked then the index, filter rules and sitemap are current', t => {
    const { code, output } = run(t, undefined, '--check');

    assert.equal(code, 0, output);
  });
});
