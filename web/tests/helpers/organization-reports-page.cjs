'use strict';

/**
 * The Findings page and the report reader of a desktop with an organization open: the real shell against
 * the fake DOM, over a library that answers in the shapes GET /api/library/* gives then. For the scenarios
 * of organization-reports-ui.test.cjs and organization-decisions-ui.test.cjs.
 */
const { bootShell, reply } = require('./shell-fixture.cjs');

const ACME = { id: 'org_acme', slug: 'acme', name: 'Acme', role: 'analyst' };
const BETA = { id: 'org_beta', slug: 'beta', name: 'Beta', role: 'analyst' };
const USER = { id: '583231', name: 'The Octocat', email: '' };
const CREATED = Date.parse('2026-12-04T05:06:07.000Z');
const HERE = organization => ({ id: organization.id, name: organization.name });

/** A report of the library; the person's own unless overridden. */
function report(overrides = {}) {
  const id = overrides.id || 'r1';
  return {
    id,
    title: 'Payments threat model',
    label: 'Threat model',
    agentId: 'appsec-threat-modeler',
    sourceKind: 'agent-review',
    sourceLabel: 'Threat model',
    workspace: 'payments-api',
    createdAt: CREATED,
    findingCount: 1,
    owner: { id: '583231', name: 'The Octocat' },
    mine: true,
    mdUrl: `/api/library/reports/${id}/md`,
    pdfUrl: null,
    docxUrl: null,
    previewUrl: `/api/library/reports/${id}`,
    sessionId: null,
    upload: null,
    quality: { status: 'pass', issueCount: 0 },
    ...overrides,
  };
}
const THEIRS = report({
  id: 'r2',
  title: 'Checkout code review',
  owner: { id: '1', name: 'Alice' },
  mine: false,
});
const finding = (from, overrides = {}) => ({
  reportId: from.id,
  id: 'TM-001',
  title: 'Unauthenticated refund endpoint',
  severity: 'HIGH',
  disposition: 'TRUE POSITIVE',
  location: 'src/refunds.js:41',
  report: from,
  ...overrides,
});

/**
 * The shell on the Findings page, loaded with `organization` open (null: none) and `active` as the
 * status says. `answer` is what a library answer adds (a function of the URL, or an object);
 * `status` what GET /api/shared-library answers; both can be replaced on the returned page. helpers are
 * page modules of their own, loaded before the shell; review: false is a viewer.
 */
async function open({
  organization = ACME,
  active = true,
  web = false,
  reports = [report(), THEIRS],
  findings = [finding(report()), finding(THEIRS, { id: 'CR-1' })],
  answer = { organization: HERE(ACME) },
  status = { state: 'signed_in', organization: { active: ACME } },
  route,
  confirm = true,
  helpers = [],
  review = true,
  sharedLibrary = {
    configured: true,
    method: 'github',
    schema: '0004',
    organization: organization && { active: organization },
  },
} = {}) {
  const live = { answer, status, route };
  const page = await bootShell({
    sessions: [{ id: 's1', repoPath: '/repos/payments-api', reportCount: 0 }],
    lastSession: 's1',
    hash: '#reports',
    preferences: { provider: 'lmstudio', models: { lmstudio: 'fixture-model' } },
    confirm,
    helpers,
    profile: { id: 'u1', review },
    beforeShell: window => {
      Object.assign(window.ThreatlintProfile, {
        web,
        shared: active,
        user: active ? USER : null,
        organization,
        sharedLibrary,
        startsFor: () => ({ organization: organization?.id ?? 'none' }),
      });
    },
    route: request => {
      const own = live.route?.(request);
      if (own) return own;
      if (request.url === '/api/shared-library') return reply(live.status);
      const url = new URL(request.url, 'http://workbench.test');
      if (request.method !== 'GET' || !url.pathname.startsWith('/api/library/')) return undefined;
      const more = typeof live.answer === 'function' ? live.answer(url) : live.answer;
      if (url.pathname === '/api/library/facets')
        return reply({ reports: reports.length, findings: findings.length, ...more });
      const [key, rows] = url.pathname.endsWith('/findings')
        ? ['findings', findings]
        : ['reports', reports];
      return reply({ [key]: rows, total: rows.length, unpublished: [], ...more });
    },
  });
  let reloads = 0;
  page.location.reload = () => {
    reloads += 1;
  };
  return Object.assign(page, { live, reloads: () => reloads });
}
const asked = (page, path, since = 0) =>
  page.after(since).filter(request => request.url.startsWith(path));
const shown = (page, id) => page.node(id).hidden === false;
const summary = page => page.node('reports-workspace').textContent;
async function press(page, id) {
  page.node(id).click();
  await page.flush();
}

module.exports = { ACME, BETA, HERE, THEIRS, report, finding, open, asked, shown, summary, press };
