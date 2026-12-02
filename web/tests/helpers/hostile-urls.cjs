'use strict';

/**
 * One table of hostile and ordinary link values, with what each checked link sink of the
 * Workbench front end does with it today. The sink pins run the real scripts under the fake DOM
 * and compare with these columns, so a check that moves keeps exactly this behaviour, and a step
 * that changes a column is a [behaviour] commit that edits the row.
 *
 * Columns (null: the sink cannot receive the value, so the row does not apply):
 * - https: the href of an https link with no username or password (management.js safeLink), the
 *   URL parser's normalized href, or '' when refused.
 * - plain: the same, and also no query and no fragment (operations.js repository links).
 * - avit: the href fpreview-run.js gives an AVIT record URL when the instance is AVIT_INSTANCE
 *   (relative values resolve against it; the path must be /nav_to.do), or '' when refused.
 * - report and chat: whether the kernel's Markdown link pass keeps the href of an anchor that
 *   arrives with this value (the raw attribute text: these rows pin the predicate; the fake DOM
 *   does not decode character references, tabs or new lines the way a browser does, which the
 *   rendering proof's fixtures cover with the real parser).
 *
 * Special characters are built with String.fromCharCode so no invisible character is written in
 * this file.
 */

const TAB = String.fromCharCode(9);
const NEWLINE = String.fromCharCode(10);
const CONTROL = String.fromCharCode(1);
const BACKSLASH = String.fromCharCode(0x5c);

const AVIT_INSTANCE = 'https://acme.service-now.com';
const OK = 'https://example.test/nav_to.do';

const HOSTILE_URLS = Object.freeze(
  [
    { name: 'https', value: OK, https: OK, plain: OK, avit: OK, report: true, chat: true },
    {
      name: 'upper-case scheme and host',
      value: 'HTTPS://Example.TEST/nav_to.do',
      https: OK,
      plain: OK,
      avit: OK,
      report: false,
      chat: false,
    },
    { name: 'javascript', value: 'javascript:alert(1)', https: '', plain: '', avit: '' },
    {
      name: 'javascript, mixed case',
      value: 'JaVaScRiPt:alert(1)',
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'javascript with a tab in the scheme',
      value: `java${TAB}script:alert(1)`,
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'javascript after a control character',
      value: `${CONTROL}javascript:alert(1)`,
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'https after a control character',
      value: `${CONTROL}${OK}`,
      https: OK,
      plain: OK,
      avit: OK,
      report: false,
      chat: false,
    },
    {
      name: 'https after a space',
      value: ` ${OK}`,
      https: OK,
      plain: OK,
      avit: OK,
      report: false,
      chat: false,
    },
    {
      name: 'https with a new line in the path',
      value: `https://example.test/nav${NEWLINE}_to.do`,
      https: OK,
      plain: OK,
      avit: OK,
      report: true,
      chat: true,
    },
    { name: 'data', value: 'data:text/html,x', https: '', plain: '', avit: '' },
    { name: 'vbscript', value: 'vbscript:msgbox(1)', https: '', plain: '', avit: '' },
    { name: 'http', value: 'http://example.test/nav_to.do', https: '', plain: '', avit: '' },
    { name: 'mailto', value: 'mailto:a@example.test', https: '', plain: '', avit: '' },
    {
      name: 'protocol-relative',
      value: '//evil.example/nav_to.do',
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'slash and backslash',
      value: `/${BACKSLASH}evil.example/nav_to.do`,
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'slash, tab, slash',
      value: `/${TAB}/evil.example/nav_to.do`,
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'a tab before two slashes',
      value: `${TAB}//evil.example/nav_to.do`,
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'slash, new line, slash',
      value: `/${NEWLINE}/evil.example/nav_to.do`,
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'backslash and slash',
      value: `${BACKSLASH}/evil.example/nav_to.do`,
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'two backslashes',
      value: `${BACKSLASH}${BACKSLASH}evil.example${BACKSLASH}nav_to.do`,
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'slash, backslash, slash',
      value: `/${BACKSLASH}/evil.example/nav_to.do`,
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'three slashes',
      value: '///evil.example/nav_to.do',
      https: '',
      plain: '',
      avit: 'https://evil.example/nav_to.do',
    },
    // An encoded slash or backslash is part of the path: it never names a host.
    {
      name: 'encoded slashes after a slash',
      value: '/%2F/evil.example/nav_to.do',
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'encoded slashes',
      value: '%2F%2Fevil.example/nav_to.do',
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'an encoded backslash',
      value: '/%5Cevil.example/nav_to.do',
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'a path on the instance',
      value: '/nav_to.do?uri=x',
      https: '',
      plain: '',
      avit: 'https://acme.service-now.com/nav_to.do?uri=x',
    },
    {
      name: 'a path relative to the instance root',
      value: 'nav_to.do',
      https: '',
      plain: '',
      avit: 'https://acme.service-now.com/nav_to.do',
    },
    {
      name: 'https, slash and backslash',
      value: `https:/${BACKSLASH}evil.example/nav_to.do`,
      https: 'https://evil.example/nav_to.do',
      plain: 'https://evil.example/nav_to.do',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'https with backslashes',
      value: `https:${BACKSLASH}${BACKSLASH}evil.example${BACKSLASH}nav_to.do`,
      https: 'https://evil.example/nav_to.do',
      plain: 'https://evil.example/nav_to.do',
      avit: 'https://evil.example/nav_to.do',
    },
    {
      name: 'username and password',
      value: 'https://user:pw@example.test/nav_to.do',
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'a host as the username',
      value: 'https://example.test@evil.example/nav_to.do',
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'percent-encoded scheme',
      value: '%6Aavascript:alert(1)',
      https: '',
      plain: '',
      avit: '',
    },
    {
      name: 'query',
      value: `${OK}?uri=x`,
      https: `${OK}?uri=x`,
      plain: '',
      avit: `${OK}?uri=x`,
      report: true,
      chat: true,
    },
    {
      name: 'fragment',
      value: `${OK}#h`,
      https: `${OK}#h`,
      plain: '',
      avit: `${OK}#h`,
      report: true,
      chat: true,
    },
    { name: 'in-page fragment', value: '#finding-1', https: '', plain: '', avit: '', report: true },
    {
      name: 'https the parser cannot read',
      value: 'https://[bad/nav_to.do',
      https: '',
      plain: '',
      avit: '',
    },
    // Not strings: the checks coerce with new URL(value), so an array from JSON is a link today.
    {
      name: 'an array holding https',
      value: [OK],
      https: OK,
      plain: OK,
      avit: OK,
      report: null,
      chat: null,
    },
    { name: 'a number', value: 42, https: '', plain: '', avit: '', report: null, chat: null },
    {
      name: 'undefined',
      value: undefined,
      https: '',
      plain: '',
      avit: null,
      report: null,
      chat: null,
    },
    { name: 'null', value: null, https: '', plain: '', avit: null, report: null, chat: null },
    { name: 'an object', value: {}, https: '', plain: '', avit: '', report: null, chat: null },
  ].map(row => Object.freeze({ report: false, chat: false, ...row })),
);

/** The rows a sink can receive in column (a column of null does not apply). */
const rowsFor = column => HOSTILE_URLS.filter(row => row[column] !== null);

module.exports = { AVIT_INSTANCE, HOSTILE_URLS, rowsFor };
