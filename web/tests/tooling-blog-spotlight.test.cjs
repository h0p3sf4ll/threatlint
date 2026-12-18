'use strict';

// docs-site/scripts/blog-spotlight.cjs writes the homepage's featured-post section from marketing/blog/posts.json and
// picks its post by page views. Each scenario runs it against a synthetic marketing/ tree in a temporary folder; the
// last one checks the real homepage is in step with its posts.json.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe, it } = require('node:test');

const spotlight = require('../../docs-site/scripts/blog-spotlight.cjs');

const TYPES = { 'security-briefing': 'Security briefing', 'product-tour': 'Product tour' };
const AUTHORS = {
  'pat-lee': {
    name: 'Pat Lee',
    avatar: '/assets/pat.jpg',
    profile: 'https://example.com/pat',
    email: 'pat@example.com',
  },
  'sam-roe': { name: 'Sam Roe', avatar: '/assets/pat.jpg' },
};
const HTACCESS = [
  'RewriteEngine On',
  'RewriteRule ^blog/old-briefing(?:/.*)?$ /blog/older-briefing/ [R=301,L]',
  'RewriteRule ^\\.blog-views(?:/|$) - [F,L]',
].join('\n');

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

/** A post page that agrees with its entry, with the given ids in its body. */
function page(post, ids = []) {
  const escape = text =>
    String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
  return [
    '<!doctype html><html><head>',
    `<meta name="author" content="${escape(AUTHORS[post.author].name)}">`,
    `<meta property="og:title" content="${escape(post.title)}">`,
    `<meta property="article:published_time" content="${post.date}">`,
    `<link rel="canonical" href="https://threatlint.dev/blog/${post.slug}/">`,
    '</head><body><main><article>',
    '<header class="post-header">',
    `<div class="section-kicker">${TYPES[post.type].toUpperCase()} · TOPIC</div>`,
    `<span class="byline-meta"><time datetime="${post.date}">Some day</time> · ${post.readMinutes} min read</span>`,
    '</header>',
    ...ids.map(id => `<h2 id="${id}">Section</h2>`),
    '</article></main></body></html>',
  ].join('\n');
}

const HOME = [
  '<main>',
  '    <section class="hero">Hero</section>',
  '    <!-- blog-spotlight:start -->',
  '    <section class="featured-post">Hand-written</section>',
  '    <!-- blog-spotlight:end -->',
  '    <section class="metric-ribbon">After</section>',
  '</main>',
  '',
].join('\n');

function site(t, posts, { home = HOME, ids = {} } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-blog-spotlight-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }));
  const write = (relative, text) => {
    const file = path.join(root, ...relative.split('/'));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  };
  write('index.html', home);
  write('.htaccess', HTACCESS);
  write('assets/cover.svg', '<svg/>');
  write('assets/pat.jpg', 'jpg');
  write('blog/posts.json', JSON.stringify({ types: TYPES, authors: AUTHORS, posts }, null, 2));
  for (const post of posts) write(`blog/${post.slug}/index.html`, page(post, ids[post.slug]));
  return {
    root,
    write,
    home: () => fs.readFileSync(path.join(root, 'index.html'), 'utf8'),
    featured: () => spotlight.featuredSlug(fs.readFileSync(path.join(root, 'index.html'), 'utf8')),
    views: lines => {
      write('views.txt', lines.join('\n') + '\n');
      return path.join(root, 'views.txt');
    },
  };
}

/** Run the script quietly; return its exit code and what it printed. */
function run(t, root, ...argv) {
  const printed = [];
  t.mock.method(console, 'log', message => printed.push(message));
  t.mock.method(console, 'error', message => printed.push(message));
  const code = spotlight.main(argv, root);
  t.mock.restoreAll();
  return { code, output: printed.join('\n') };
}

const POSTS = [
  entry('newest-briefing', '2026-12-10'),
  entry('older-briefing', '2026-11-03'),
  entry('tour', '2026-11-20', 'product-tour', {
    image: { src: '/assets/cover.svg', width: 1020, height: 1320, cover: true },
  }),
];

describe('Feature: the spotlight features the most-viewed post', () => {
  it('Scenario: Given page views when written then the most-viewed post is featured, counting its old URL', t => {
    const s = site(t, POSTS);
    const views = s.views([
      '112026 /blog/older-briefing/ 30',
      '112026 /blog/old-briefing/ 15',
      '122026 /blog/newest-briefing/ 40',
      '122026 /blog/ 500',
      '122026 / 900',
      '122026 /blog/retired-post/ 300',
    ]);

    const { code, output } = run(t, s.root, '--views', views);

    assert.equal(code, 0, output);
    assert.equal(s.featured(), 'older-briefing');
    assert.match(output, /older-briefing 45, newest-briefing 40, tour 0/);
    assert.match(s.home(), /<h2 id="featured-title"><a href="\/blog\/older-briefing\/">/);
    assert.match(s.home(), /<section class="hero">Hero<\/section>\n {4}<!-- blog-spotlight:start/);
    assert.match(s.home(), /<!-- blog-spotlight:end -->\n {4}<section class="metric-ribbon">/);
  });

  it('Scenario: Given a tie when written then the newer post is featured', t => {
    const s = site(t, POSTS);
    const views = s.views(['122026 /blog/older-briefing/index.html 20', '122026 /blog/tour 20']);

    assert.equal(run(t, s.root, '--views', views).code, 0);
    assert.equal(s.featured(), 'tour');
  });

  it('Scenario: Given --months 2 when written then only the two latest months count', t => {
    const s = site(t, POSTS);
    const views = s.views([
      '102026 /blog/older-briefing/ 900',
      '112026 /blog/older-briefing/ 10',
      '122026 /blog/newest-briefing/ 12',
    ]);

    assert.equal(run(t, s.root, '--views', views, '--months', '2').code, 0);
    assert.equal(s.featured(), 'newest-briefing');
    assert.equal(run(t, s.root, '--views', views).code, 0);
    assert.equal(s.featured(), 'older-briefing');
  });

  it('Scenario: Given no views for any post when written then the featured post is kept', t => {
    const s = site(t, POSTS);
    assert.equal(run(t, s.root, '--post', 'tour').code, 0);
    const views = s.views(['122026 /blog/ 50', '122026 /blog/retired-post/ 9']);

    const { code, output } = run(t, s.root, '--views', views);

    assert.equal(code, 0, output);
    assert.equal(s.featured(), 'tour');
    assert.match(output, /Kept .*no page views for any post/);
  });

  it('Scenario: Given a malformed views file when written then it is refused and nothing changes', t => {
    const s = site(t, POSTS);
    const views = s.views(['122026 /blog/tour/ 20', 'not a views line']);

    const { code, output } = run(t, s.root, '--views', views);

    assert.equal(code, 1);
    assert.match(output, /line 2 is not "MMYYYY \/blog\/<slug>\/ <views>"/);
    assert.equal(s.home(), HOME);
  });

  it('Scenario: Given no views when written then the marked post is kept, or the newest without a mark', t => {
    const s = site(t, POSTS);
    assert.equal(run(t, s.root).code, 0);
    assert.equal(s.featured(), 'newest-briefing');

    assert.equal(run(t, s.root, '--post', 'older-briefing').code, 0);
    assert.equal(run(t, s.root).code, 0);
    assert.equal(s.featured(), 'older-briefing');
  });
});

describe('Feature: the spotlight is rendered from posts.json', () => {
  it('Scenario: Given a spotlight entry when written then its blurb, facts and action are shown', t => {
    const posts = [
      entry('newest-briefing', '2026-12-10', 'security-briefing', {
        title: 'Fix <script> & "quotes"',
        spotlight: {
          blurb: 'The longer pitch.',
          factsLabel: 'Briefing at a glance',
          facts: [
            { value: '9.2', label: 'CVSS v4' },
            { value: '8', label: 'flaws' },
            { value: '0', label: 'clones' },
          ],
          action: { label: 'Run it', href: '#run-it' },
        },
      }),
    ];
    const s = site(t, posts, { ids: { 'newest-briefing': ['run-it'] } });

    assert.equal(run(t, s.root).code, 0);
    const home = s.home();

    assert.match(home, /<div class="section-kicker">FEATURED BRIEFING<\/div>/);
    assert.match(
      home,
      /<a href="\/blog\/newest-briefing\/">Fix &lt;script&gt; &amp; &quot;quotes&quot;<\/a>/,
    );
    assert.match(home, /<p>The longer pitch\.<\/p>/);
    assert.match(home, /<ul class="featured-facts" aria-label="Briefing at a glance">/);
    assert.equal((home.match(/<li><strong>/g) ?? []).length, 3);
    assert.match(
      home,
      /<a class="button button-primary" href="\/blog\/newest-briefing\/">Read the briefing <span aria-hidden="true">→<\/span><\/a>/,
    );
    assert.match(home, /href="\/blog\/newest-briefing\/#run-it">Run it </);
    assert.match(
      home,
      /By <a href="https:\/\/example\.com\/pat" target="_blank" rel="noopener noreferrer author">Pat Lee<\/a> · 4 min read/,
    );
    assert.match(home, /Questions or support: <a href="mailto:pat@example\.com">/);
  });

  it('Scenario: Given a post without a spotlight entry when written then its card summary and image are shown', t => {
    const s = site(t, [{ ...POSTS[2], author: 'sam-roe' }]);

    assert.equal(run(t, s.root).code, 0);
    const home = s.home();

    assert.match(home, /<div class="section-kicker">FEATURED TOUR<\/div>/);
    assert.match(home, /<p>Summary of tour\.<\/p>/);
    assert.match(home, /width="1020" height="1320" alt="" class="featured-cover">/);
    assert.match(home, />Read the tour </);
    assert.match(home, /By Sam Roe · 4 min read/);
    assert.doesNotMatch(home, /featured-facts|button-outline|featured-contact/);
  });
});

describe('Feature: --check refuses a spotlight that has drifted from posts.json', () => {
  it('Scenario: Given a hand-edited spotlight when checked then it fails and writes nothing', t => {
    const s = site(t, POSTS);
    assert.equal(run(t, s.root, '--post', 'tour').code, 0);
    const written = s.home();
    assert.equal(run(t, s.root, '--check').code, 0);
    assert.equal(run(t, s.root).code, 0);
    assert.equal(s.home(), written);

    s.write('index.html', written.replace('Summary of tour.', 'Edited by hand.'));
    const { code, output } = run(t, s.root, '--check');

    assert.equal(code, 1);
    assert.match(output, /out of date\. Run: node docs-site\/scripts\/blog-spotlight\.cjs/);
    assert.match(s.home(), /Edited by hand\./);
  });

  const broken = {
    'two facts': {
      facts: [
        { value: '1', label: 'a' },
        { value: '2', label: 'b' },
      ],
      factsLabel: 'x',
    },
    'facts without a label': {
      facts: [
        { value: '1', label: 'a' },
        { value: '2', label: 'b' },
        { value: '3', label: 'c' },
      ],
    },
    'an action to a missing anchor': { action: { label: 'Go', href: '#nowhere' } },
    'an action off the site': { action: { label: 'Go', href: 'https://example.com/' } },
    'an unknown key': { kicker: 'FEATURED THING' },
  };
  for (const [name, entrySpotlight] of Object.entries(broken)) {
    it(`Scenario: Given a spotlight with ${name} when written then it is refused`, t => {
      const s = site(t, [
        entry('newest-briefing', '2026-12-10', 'security-briefing', { spotlight: entrySpotlight }),
      ]);

      const { code, output } = run(t, s.root);

      assert.equal(code, 1);
      assert.match(output, /post "newest-briefing": "spotlight"/);
      assert.equal(s.home(), HOME);
    });
  }

  it('Scenario: Given conflicting or incomplete options when run then the usage is refused', t => {
    const s = site(t, POSTS);
    const views = s.views(['122026 /blog/tour/ 1']);

    for (const argv of [
      ['--views', views, '--post', 'tour'],
      ['--months', '2'],
      ['--views', views, '--months', '0'],
      ['--post', 'no-such-post'],
      ['--views'],
      ['--surprise'],
    ]) {
      assert.equal(run(t, s.root, ...argv).code, 1, argv.join(' '));
    }
    assert.equal(s.home(), HOME);
  });
});

describe('Feature: the published homepage is in step with posts.json', () => {
  it('Scenario: Given the repository when checked then the spotlight is current', t => {
    const { code, output } = run(t, undefined, '--check');

    assert.equal(code, 0, output);
  });
});
