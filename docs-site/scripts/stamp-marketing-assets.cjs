'use strict';

/**
 * Give the marketing stylesheets a content-versioned URL (/styles.css?v=<sha256 prefix>) in every marketing page, so a
 * deploy reaches browsers that cached an older stylesheet instead of showing new pages with old styles. The deploy
 * workflow runs this on its checkout before staging and verification; the repository keeps plain URLs.
 *
 *   node docs-site/scripts/stamp-marketing-assets.cjs          rewrite the pages in place
 *   node docs-site/scripts/stamp-marketing-assets.cjs --check  exit 1 if any page is not stamped with the current hash
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const MARKETING = path.resolve(__dirname, '../../marketing');
const ASSETS = ['/styles.css', '/blog/blog.css'];

function version(asset) {
  return crypto
    .createHash('sha256')
    .update(fs.readFileSync(path.join(MARKETING, asset.slice(1))))
    .digest('hex')
    .slice(0, 12);
}
function pages(directory = MARKETING) {
  return fs.readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) return file === path.join(MARKETING, 'docs') ? [] : pages(file);
    return entry.name.endsWith('.html') ? [file] : [];
  });
}
/** Every href to a stamped asset, with or without an earlier ?v=, points at the current version. */
function stamp(html, versions) {
  let result = html;
  for (const [asset, hash] of Object.entries(versions)) {
    const pattern = new RegExp(
      `href="${asset.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:\\?v=[0-9a-f]+)?"`,
      'g',
    );
    result = result.replace(pattern, `href="${asset}?v=${hash}"`);
  }
  return result;
}

function main(argv = process.argv.slice(2)) {
  const check = argv.includes('--check');
  const versions = Object.fromEntries(ASSETS.map(asset => [asset, version(asset)]));
  const stale = [];
  for (const file of pages()) {
    const html = fs.readFileSync(file, 'utf8');
    const stamped = stamp(html, versions);
    if (stamped === html) continue;
    if (check) stale.push(path.relative(MARKETING, file));
    else fs.writeFileSync(file, stamped);
  }
  if (check && stale.length) {
    console.error(`Stylesheet versions are stale in: ${stale.join(', ')}`);
    return 1;
  }
  console.log(
    `${check ? 'Checked' : 'Stamped'} marketing stylesheets: ${Object.entries(versions)
      .map(([asset, hash]) => `${asset}?v=${hash}`)
      .join(', ')}`,
  );
  return 0;
}

if (require.main === module) process.exitCode = main();
module.exports = { stamp, version, pages, main };
