'use strict';

/**
 * What the rendering proof renders: every Workbench view on the local server, the hosted and
 * desktop states, the sign-in page's states, one Markdown detail and one print layout, each with
 * the fixed list of elements whose computed styles are compared.
 *
 * States static routing cannot render, and so are not proven here: the Electron preload's real
 * IPC (the bridge is an inert stand-in), the Auth0 redirect and silent sign-in (the tenant origin
 * is aborted), the gateway's worker proxy and its 409 profile changes, live WebSocket events from a
 * run, and any state that needs a click other than the one detail listed below.
 */

const { TEXT_MARKER } = require('./fixtures.cjs');

/** The views index.html declares, in document order (id="view-<name>"). */
function viewsOf(indexHtml) {
  return [...String(indexHtml).matchAll(/\bid="view-([a-z0-9-]+)"/g)].map(match => match[1]);
}

function workbenchSelectors(view) {
  const scope = `#view-${view}`;
  return [
    'body',
    '.sidebar',
    '.sidebar .nav-item.active',
    '.topbar',
    scope,
    `${scope} h1`,
    `${scope} h2`,
    `${scope} p`,
    `${scope} button`,
    `${scope} input`,
    `${scope} select`,
    `${scope} label`,
    `${scope} a`,
  ];
}

const LOGIN_SELECTORS = Object.freeze([
  'body',
  'h1',
  '#login-title',
  '#login-description',
  '#identity-options',
  '.identity-button',
  '#login-error',
  '#company-context',
  '#workspace-options',
  '#organization-list button',
]);

const HOSTED_SELECTORS = Object.freeze([
  '#web-profile',
  '#web-profile-name',
  '#web-workspaces',
  '#web-signout',
  '#profile-avatar',
]);

/**
 * The full list of pages for a revision whose index.html is given. Each page: { name, profile
 * (site routing: local, hosted or login), fixtures (fixtures.forProfile name), csp ('workbench' or
 * 'gateway'), path, desktop?, actions?, media?, styles, textMarkers }.
 */
function allPages(indexHtml) {
  const pages = viewsOf(indexHtml).map(view => ({
    name: `local #${view}`,
    profile: 'local',
    fixtures: 'local',
    csp: 'workbench',
    path: view === 'workbench' ? '/' : `/#${view}`,
    styles: workbenchSelectors(view),
    textMarkers: [TEXT_MARKER],
  }));
  for (const view of ['workbench', 'settings']) {
    pages.push({
      name: `hosted #${view}`,
      profile: 'hosted',
      fixtures: 'hosted',
      csp: 'gateway',
      path: `/#${view}`,
      styles: [...workbenchSelectors(view), ...HOSTED_SELECTORS],
      textMarkers: [TEXT_MARKER],
    });
    pages.push({
      name: `desktop #${view}`,
      profile: 'local',
      fixtures: 'desktop',
      csp: 'workbench',
      path: `/#${view}`,
      desktop: true,
      styles: workbenchSelectors(view),
      textMarkers: [TEXT_MARKER],
    });
  }
  pages.push({
    // The one Markdown path at load: a skill's workflow opens through safeMarkdown (DOMPurify).
    name: 'local #skills detail',
    profile: 'local',
    fixtures: 'local',
    csp: 'workbench',
    path: '/#skills',
    actions: [{ click: '#skills-grid .skill-card' }],
    styles: [...workbenchSelectors('skills'), '#detail-content', '#detail-content .markdown h1'],
    textMarkers: [],
  });
  pages.push({
    // Sidekick's PDF export adds body.sk-printing and prints; the print rules apply only then.
    name: 'local #sk-trends print',
    profile: 'local',
    fixtures: 'local',
    csp: 'workbench',
    path: '/#sk-trends',
    media: 'print',
    actions: [{ bodyClass: 'sk-printing' }],
    styles: workbenchSelectors('sk-trends'),
    textMarkers: [],
  });
  const login = (name, fixtures, path) => ({
    name,
    profile: 'login',
    fixtures,
    csp: 'gateway',
    path,
    styles: LOGIN_SELECTORS,
    textMarkers: fixtures === 'login-chooser' ? [TEXT_MARKER] : [],
  });
  pages.push(
    login('login signed out', 'login', '/login'),
    login('login provider-logout notice', 'login', '/login?notice=provider-logout'),
    login('login company /c/proof-co', 'login-company', '/c/proof-co'),
    login('login workspace chooser', 'login-chooser', '/login?choose=1'),
  );
  return pages;
}

/** A page by name, or an error naming the ones that exist. */
function pickPages(pages, names) {
  if (!names) return pages;
  return names.map(name => {
    const page = pages.find(candidate => candidate.name === name);
    if (!page)
      throw new Error(`no page '${name}'; pages are: ${pages.map(p => p.name).join(', ')}`);
    return page;
  });
}

module.exports = { viewsOf, allPages, pickPages, workbenchSelectors, LOGIN_SELECTORS };
