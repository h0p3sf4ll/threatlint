'use strict';

/**
 * The page the system browser shows during a GitHub sign-in to the team library
 * (lib/routes/github-sign-in.cjs), in the look of the marketing site (marketing/styles.css): its
 * colors, its mark and its type. It loads nothing: the mark and the icons are inline, the fonts are the
 * computer's own, and the one style sheet is allowed by its digest (STYLE_SOURCE) in the routes'
 * Content-Security-Policy, so no other style, and no script, can run. Every text is escaped.
 */
const crypto = require('node:crypto');

const STYLE = `
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:30px;padding:32px 20px;background:radial-gradient(ellipse 700px 560px at 88% 8%,rgba(36,131,123,.24),transparent 70%),radial-gradient(ellipse 640px 520px at 8% 96%,rgba(24,102,116,.2),transparent 70%),#07131b;color:#edf6f5;font-family:Inter,ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased;line-height:1.7}
header{display:flex;align-items:center;gap:11px;font-size:26px;line-height:1;font-weight:800;letter-spacing:-1.3px}
header b{color:#8ce5c7;font-weight:800}
header small{display:block;margin-top:8px;font-size:9px;letter-spacing:2.4px;font-weight:700;color:#8ea9ae}
main{width:100%;max-width:480px;padding:42px 38px;text-align:center;border:1px solid rgba(124,214,195,.29);border-radius:18px;background:linear-gradient(145deg,#0f2b34,#07161e);box-shadow:0 30px 85px rgba(0,0,0,.36)}
.sign{display:grid;place-items:center;width:58px;height:58px;margin:0 auto;border:1px solid;border-radius:16px}
.done{color:#8ce5c7;background:rgba(140,229,199,.1)}
.wait{color:#81d7df;background:rgba(129,215,223,.1)}
.stop{color:#f9cb8f;background:rgba(249,203,143,.1)}
h1{margin:24px 0 12px;font-size:29px;line-height:1.2;font-weight:800;letter-spacing:-.045em}
p{margin:12px 0 0;font-size:16px;color:#aebfc3;overflow-wrap:anywhere}
footer{font-size:13px;color:#8fa9ad}
@media(max-width:430px){main{padding:34px 22px}h1{font-size:25px}}
`;
const STYLE_SOURCE = `'sha256-${crypto.createHash('sha256').update(STYLE).digest('base64')}'`;

/** The marketing site's mark (marketing/assets/mark.svg). */
const MARK =
  '<svg width="36" height="40" viewBox="0 0 40 44" fill="none" aria-hidden="true"><path d="M20 2 36 8v13c0 9-7.4 16.4-16 21C11.4 37.4 4 30 4 21V8L20 2Z" fill="#78dcc0" fill-opacity=".1" stroke="#78dcc0" stroke-width="1.7"/><path d="M11 14h18M20 14v16M15 23l5 7 8-12" stroke="#91ebd0" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
/** How a page looks: a step that worked, one still running, or one that needs the person. */
const SIGNS = Object.freeze({
  done: 'M5 13l5 5 9-11',
  wait: 'M12 7v5l3 3M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18',
  stop: 'M12 7v6M12 17v.01M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18',
});

const ESCAPES = Object.freeze({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
});
const escapeHtml = text => String(text).replace(/[&<>"']/g, character => ESCAPES[character]);

/** A page: its sign (a key of SIGNS), its heading, and its paragraphs; empty ones are left out. */
function signInPage({ sign, heading, paragraphs }) {
  const body = paragraphs
    .filter(text => typeof text === 'string' && text)
    .map(text => `<p>${escapeHtml(text)}</p>`)
    .join('\n');
  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="theme-color" content="#07131b">',
    `<title>${escapeHtml(heading)} · Threatlint</title>`,
    `<style>${STYLE}</style>`,
    '</head>',
    '<body>',
    `<header>${MARK}<div>threat<b>lint</b><small>APPLICATION SECURITY</small></div></header>`,
    '<main>',
    `<div class="sign ${sign}"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="${SIGNS[sign]}" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg></div>`,
    `<h1>${escapeHtml(heading)}</h1>`,
    body,
    '</main>',
    '<footer>Find. Explain. Act.</footer>',
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

module.exports = { signInPage, escapeHtml, STYLE_SOURCE };
