'use strict';

/**
 * What the rendering proof renders: every Workbench view on the local server, the hosted and
 * desktop states, the sign-in page's states, one Markdown detail, one print layout and one page of
 * tone specimens (the proof's own markup), each with the fixed list of elements whose computed
 * styles are compared.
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
 * Tone and surface states no fixture reaches at load (an error toast, scan-import errors, run
 * stages, chips, history entries, Sidekick's bad headline, a medium severity, the management
 * cards and stats and the provider options), as the proof's own markup: [tag, className, children]. Each
 * styles entry below is matched inside #render-proof-specimens, so a step that writes one of
 * these rules' colours as a token is compared on a real computed style, not only on a page that
 * never shows it. The markup is synthetic: it proves what the stylesheets give these selectors,
 * not that the scripts build these states.
 */
const TONE_SPECIMENS = Object.freeze([
  ['div', 'toast error', 'Error toast'],
  [
    'ol',
    'scanimport-steps',
    [
      ['li', 'error', [['span', 'scanimport-step-mark', '1']]],
      ['li', '', [['span', 'scanimport-step-mark', '2']]],
    ],
  ],
  ['p', 'scanimport-status scanimport-status-error', 'Import failed'],
  ['span', 'scanimport-pill scanimport-pill-error', 'error'],
  [
    'div',
    'avit-card',
    [
      ['span', 'stage-error', 'error'],
      ['span', 'stage-cancelled', 'cancelled'],
      ['span', 'stage-out-of-scope', 'out of scope'],
      ['span', 'avit-stage stage-blocked', 'blocked'],
      ['span', 'avit-stage stage-skipped', 'skipped'],
      ['span', 'avit-stage stage-rule-not-tuned', 'rule not tuned'],
      ['span', 'avit-stage stage-triage-not-applied', 'triage not applied'],
      ['span', 'avit-stage stage-fix-not-prepared', 'fix not prepared'],
    ],
  ],
  [
    'div',
    'fp-run',
    [
      ['span', 'stage-error', 'error'],
      ['span', 'stage-cancelled', 'cancelled'],
    ],
  ],
  [
    'ol',
    'fp-history',
    [
      [
        'li',
        'fp-history-entry error',
        [
          ['span', 'fp-history-stage', 'stage'],
          ['span', 'fp-history-detail', 'detail'],
        ],
      ],
    ],
  ],
  ['span', 'chip chip-error', 'error'],
  ['span', 'chip chip-blocked', 'blocked'],
  ['span', 'chip chip-skipped', 'skipped'],
  ['div', 'sk-headline bad', [['strong', '', 'Bad']]],
  ['span', 'severity-MEDIUM', 'MEDIUM'],
  [
    'div',
    'management-dialog',
    [['div', 'model-options', [['label', 'model-option', 'Dialog option']]]],
  ],
  [
    'div',
    'settings-card',
    [['div', 'model-options', [['label', 'model-option', 'Settings option']]]],
  ],
  ['div', 'scanimport-drop', 'Drop'],
  ['div', 'fpreview-outcomes', 'Outcomes'],
  ['article', 'management-connection', 'Connection'],
  ['ul', 'integration-list', [['li', 'integration-row', 'Integration']]],
  ['article', 'management-finding', 'Finding'],
  ['div', 'management-role-grid', [['article', '', 'Role']]],
  ['div', 'management-pull-source', 'Source'],
  ['div', 'management-pull-result', 'Result'],
  // A token step's neighbour: font-family var(--serif), a token no sheet defines.
  ['div', 'management-stats', [['article', '', [['strong', '', '42']]]]],
]);

const TONE_SPECIMEN_SELECTORS = Object.freeze(
  [
    '.toast.error',
    '.scanimport-steps li.error',
    '.scanimport-steps li.error .scanimport-step-mark',
    '.scanimport-steps li:not(.error)',
    '.scanimport-status.scanimport-status-error',
    '.scanimport-pill-error',
    '.avit-card .stage-error',
    '.avit-card .stage-cancelled',
    '.avit-card .stage-out-of-scope',
    '.avit-card .avit-stage.stage-blocked',
    '.avit-card .avit-stage.stage-skipped',
    '.avit-card .avit-stage.stage-rule-not-tuned',
    '.avit-card .avit-stage.stage-triage-not-applied',
    '.avit-card .avit-stage.stage-fix-not-prepared',
    '.fp-run .stage-error',
    '.fp-run .stage-cancelled',
    '.fp-history-entry.error .fp-history-stage',
    '.fp-history-entry.error .fp-history-detail',
    '.chip-error',
    '.chip-blocked',
    '.chip-skipped',
    '.sk-headline.bad strong',
    '.severity-MEDIUM',
    '.management-dialog .model-option',
    '.settings-card .model-option',
    '.scanimport-drop',
    '.fpreview-outcomes',
    '.management-connection',
    '.integration-list',
    '.management-finding',
    '.management-role-grid article',
    '.management-pull-source',
    '.management-pull-result',
    '.management-stats strong',
  ].map(selector => `#render-proof-specimens ${selector}`),
);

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
  pages.push({
    // States no fixture reaches, as the proof's own markup (TONE_SPECIMENS).
    name: 'local tone specimens',
    profile: 'local',
    fixtures: 'local',
    csp: 'workbench',
    path: '/',
    actions: [{ specimen: TONE_SPECIMENS }],
    styles: ['body', ...TONE_SPECIMEN_SELECTORS],
    textMarkers: [],
  });
  // What the Workbench shell's report library, reader, false-positive dialog and Finding triage
  // setup check draw (the code the app.js split moves into workbench-*.js), on local-findings.
  const findings = (name, path, actions, extra) => ({
    name,
    profile: 'local',
    fixtures: 'local-findings',
    csp: 'workbench',
    path,
    actions,
    styles: [...workbenchSelectors(path.slice(2)), ...extra],
    textMarkers: [TEXT_MARKER],
  });
  // The sidebar's bottom bar covers the workspace list at some widths, so this click is dispatched.
  const openWorkspace = { dispatch: '#session-list .session-button' };
  const readSaved = { click: '#report-list .report-card .button.primary' };
  const findingsTab = { click: '#report-tab-findings' };
  const READER = [
    '#report-dialog',
    '#report-reader-title',
    '#report-quality',
    '#report-markdown',
    '#report-findings .finding-card',
    '#report-findings .finding-card-actions .button',
    '#report-findings .disposition-badge',
  ];
  pages.push(
    findings(
      'local #reports list',
      '/#reports',
      [openWorkspace],
      [
        '#report-list .report-card',
        '#report-list .report-card h3',
        '#report-list .report-card-status',
        '#report-list .report-card .button',
      ],
    ),
    findings('local #reports example reader', '/#reports', [{ click: '#reports-example' }], READER),
    findings(
      'local #reports example findings',
      '/#reports',
      [{ click: '#reports-example' }, findingsTab],
      READER,
    ),
    findings(
      'local #reports saved findings',
      '/#reports',
      [openWorkspace, readSaved, findingsTab],
      READER,
    ),
    findings(
      'local #reports false-positive dialog',
      '/#reports',
      [
        openWorkspace,
        readSaved,
        findingsTab,
        { click: '#report-findings button:has-text("Close FP & tune Semgrep")' },
      ],
      ['#fp-action-dialog', '#fp-action-title', '#fp-snow-status', '#fp-semgrep-rule'],
    ),
    findings(
      'local #fpreview setup checklist',
      '/#fpreview',
      [],
      ['#fpreview-setup', '#fpreview-setup li', '#fpreview-setup a'],
    ),
  );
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

module.exports = {
  viewsOf,
  allPages,
  pickPages,
  workbenchSelectors,
  LOGIN_SELECTORS,
  TONE_SPECIMENS,
  TONE_SPECIMEN_SELECTORS,
};
