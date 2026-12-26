'use strict';

/**
 * The documentation's search index: one entry for each section of a published page, read from the page's
 * Markdown. docusaurus.config.js writes it after a build, src/theme/SearchBar loads it when a reader opens
 * the search, and nothing a reader types leaves their browser.
 */

const fs = require('node:fs');
const path = require('node:path');

const INDEX_FILE = 'search-index.json';
const ENTITIES = { '&lt;': '<', '&gt;': '>', '&#124;': '|', '&#96;': '`', '&amp;': '&' };

/** Markdown as a reader sees it, on one line: links by their text, code as it is written, no markup. */
function plainText(markdown) {
  return markdown
    .replace(/!?\[([^\]]*)\]\([^)\s]*\)/g, '$1')
    .split(/(`+[^`]*`+)/)
    .map((part, index) =>
      index % 2
        ? part.replace(/^`+|`+$/g, '')
        : part
            .replace(/<\/?[a-z][^>]*>/gi, ' ')
            .replace(/^\s*:::\w*/gm, ' ')
            .replace(/\|(?:\s*:?-{3,}:?\s*\|)+/g, ' ')
            .replace(/\*\*|\|/g, ' '),
    )
    .join('')
    .replace(/&(?:lt|gt|amp|#124|#96);/g, entity => ENTITIES[entity])
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * [{ heading, anchor, text }] of one page; the page's title is the first, with no anchor. JSON examples and
 * schemas are left out: they are long, and the text around them names what they are about.
 */
function sections(markdown, { slugger, headingId }) {
  const body = markdown.replace(/\r\n/g, '\n').replace(/^---\n[\s\S]*?\n---\n/, '');
  const found = [{ heading: '', anchor: '', lines: [] }];
  let fence = null,
    comment = false;
  for (const line of body.split('\n')) {
    const mark = /^\s*(`{3,}|~{3,})(\w*)/.exec(line);
    if (fence) {
      if (mark && !mark[2] && mark[1].startsWith(fence.mark)) fence = null;
      else if (!fence.skip) found.at(-1).lines.push(line);
      continue;
    }
    // A comment starts a line and ends with the line that closes it; one shown as code is text.
    if (comment || line.trimStart().startsWith('<!--')) {
      comment = !line.includes('-->');
      continue;
    }
    if (mark) {
      fence = { mark: mark[1], skip: mark[2] === 'json' };
      continue;
    }
    const title = /^(#{1,6})\s+(.+?)\s*$/.exec(line);
    if (!title) {
      found.at(-1).lines.push(line.replace(/^\s*(?:[-*+>]|\d+\.)\s+/, ''));
      continue;
    }
    const { text, id } = headingId(title[2]);
    const heading = plainText(text);
    const anchor = slugger.slug(id || heading);
    if (title[1].length === 1) found[0].heading ||= heading;
    else found.push({ heading, anchor, lines: [] });
  }
  return found.map(({ lines, ...section }) => ({ ...section, text: plainText(lines.join('\n')) }));
}

/**
 * Writes the index of `docs` ([{ title, permalink, file }]) into outDir and answers its entries. A result
 * that leads to a heading the built page does not have fails the build.
 */
function writeSearchIndex({ docs, outDir, baseUrl, createSlugger, headingId }) {
  const entries = [];
  for (const { title, permalink, file } of docs) {
    const html = fs.readFileSync(
      path.join(outDir, permalink.slice(baseUrl.length), 'index.html'),
      'utf8',
    );
    const page = fs.readFileSync(file, 'utf8');
    for (const { heading, anchor, text } of sections(page, {
      slugger: createSlugger(),
      headingId,
    })) {
      if (anchor && !html.includes(`id="${anchor}"`) && !html.includes(`id=${anchor}`))
        throw new Error(`Search index: ${permalink} has no heading #${anchor}`);
      entries.push({
        id: entries.length,
        url: anchor ? `${permalink}#${anchor}` : permalink,
        page: title,
        heading: anchor ? heading : '',
        text,
      });
    }
  }
  fs.writeFileSync(path.join(outDir, INDEX_FILE), JSON.stringify(entries));
  return entries;
}

module.exports = { INDEX_FILE, plainText, sections, writeSearchIndex };
