'use strict';

// The Findings page of a desktop with an organization open (web/public/workbench-reports.js): the
// organization's name in its texts, who may delete, an answer for another organization than the page
// was loaded with, the This computer view, and what the page says about reports the organization's
// library does not have (notHere, onlyHere). Every scenario boots the real shell against the fake
// DOM; the library answers in the shapes GET /api/library/* gives with an organization open.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { descendants } = require('./helpers/dom.cjs');
const { bootShell, buttonIn, reply } = require('./helpers/shell-fixture.cjs');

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
 * `status` what GET /api/shared-library answers; both can be replaced on the returned page.
 */
async function open({
  organization = ACME,
  active = true,
  sharing = 'on',
  web = false,
  reports = [report(), THEIRS],
  findings = [finding(report()), finding(THEIRS, { id: 'CR-1' })],
  answer = { organization: HERE(ACME) },
  status = { state: 'signed_in', organization: { active: ACME } },
  route,
  confirm = true,
} = {}) {
  const live = { answer, status, route };
  const page = await bootShell({
    sessions: [{ id: 's1', repoPath: '/repos/payments-api', reportCount: 0 }],
    lastSession: 's1',
    hash: '#reports',
    preferences: { provider: 'lmstudio', models: { lmstudio: 'fixture-model' } },
    confirm,
    profile: { id: 'u1' },
    beforeShell: window => {
      Object.assign(window.ThreatlintProfile, {
        web,
        shared: active,
        user: active ? USER : null,
        organization,
        sharedLibrary: {
          configured: true,
          method: 'github',
          schema: '0004',
          organization: organization && { active: organization, sharing },
        },
      });
    },
    route: request => {
      const own = live.route?.(request);
      if (own) return own;
      if (request.url === '/api/shared-library') return reply(live.status);
      const url = new URL(request.url, 'http://workbench.test');
      if (request.method !== 'GET' || !url.pathname.startsWith('/api/library/')) return undefined;
      const computer = url.searchParams.get('on') === 'computer';
      const more =
        typeof live.answer === 'function' ? live.answer(url) : computer ? {} : live.answer;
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
const deletes = page =>
  descendants(page.node('report-list'), item => item.textContent === 'Delete…').length;
async function press(page, id) {
  page.node(id).click();
  await page.flush();
}

describe('Feature: the Findings page names the open organization', () => {
  it('Scenario: Given an analyst in Acme, when the page opens, then it says who the reports are shared with, shows owners, and any report can be deleted', async () => {
    const page = await open();
    assert.equal(summary(page), '2 findings in 2 reports shared with everyone in Acme.');
    assert.equal(shown(page, 'findings-owner-heading'), true);
    assert.deepEqual(
      page.node('findings-rows').children.map(row => row.children[6].textContent),
      ['The OctocatYours', 'Alice'],
    );
    assert.equal(deletes(page), 2);
    const since = page.requests.length;
    buttonIn(page.node('report-list').children[1], 'Delete…').click();
    await page.flush();
    assert.equal(
      page.confirmations.at(-1),
      'Delete "Checkout code review" from the report library? It was saved by Alice. Everyone in Acme loses access to it. Downloaded copies and tracker attachments will remain.',
    );
    assert.deepEqual(
      page
        .after(since)
        .filter(request => request.method === 'DELETE')
        .map(request => request.url),
      ['/api/library/reports/r2'],
    );
  });

  it('Scenario: Given each role, when the page opens, then a viewer deletes only their own reports, and an administrator any', async () => {
    for (const [role, count] of [
      ['viewer', 1],
      ['analyst', 2],
      ['administrator', 2],
      ['owner', 1],
    ]) {
      const page = await open({ organization: { ...ACME, role } });
      assert.equal(deletes(page), count, role);
    }
  });

  it('Scenario: Given an organization whose library is not there yet (active: false), when the page opens, then every text and rule is the local library’s and Acme is not named', async () => {
    const page = await open({
      active: false,
      answer: {},
      reports: [report({ owner: null, previewUrl: '/api/report/s1/a/1/json', sessionId: 's1' })],
      findings: [],
    });
    assert.equal(
      summary(page),
      '0 findings in 1 report saved on this computer, from every workspace.',
    );
    assert.equal(shown(page, 'library-place'), false);
    assert.equal(shown(page, 'findings-owner-heading'), false);
    buttonIn(page.node('report-list'), 'Delete…').click();
    await page.flush();
    assert.doesNotMatch(page.confirmations.at(-1), /Acme|sign in/);
    assert.match(
      page.confirmations.at(-1),
      /until you open that organization and delete it in the Report library\.$/,
    );
    assert.equal(
      asked(page, '/api/library/reports').every(item => !/on=/.test(item.url)),
      true,
    );
  });

  it('Scenario: Given an organization whose name holds markup, when the page opens, then it is text', async () => {
    const page = await open({ organization: { ...ACME, name: '<img onerror>' } });
    assert.match(summary(page), /everyone in <img onerror>\.$/);
    assert.equal(page.node('library-place-organization').textContent, '<img onerror>');
    assert.equal(page.node('library-place-organization').children.length, 0);
  });
});

describe('Feature: an answer for another organization is never shown as the open one’s', () => {
  it('Scenario: Given answers without an organization key, when the page loads and refreshes, then the status is not read and nothing loads again', async () => {
    const page = await open({ answer: {} });
    await press(page, 'refresh-reports');
    assert.equal(asked(page, '/api/shared-library').length, 0);
    assert.equal(page.reloads(), 0);
    assert.equal(page.node('report-list').children.length, 2);
  });

  for (const [what, organization, active] of [
    ['another organization', HERE(BETA), BETA],
    ['no organization', null, null],
  ])
    it(`Scenario: Given an answer for ${what} and a status that says the same, when the lists load, then the rows are not shown and the page loads again once`, async () => {
      const page = await open();
      page.live.answer = { organization };
      page.live.status = { state: 'signed_in', organization: { active } };
      await press(page, 'refresh-reports');
      assert.equal(page.reloads(), 1, 'one reload for the count and both lists');
      assert.equal(page.node('findings-rows').children.length, 0);
      assert.equal(deletes(page), 0);
    });

  it('Scenario: Given an answer for another organization while the status still names Acme, when the list is asked once more, then the right answer is shown, and a wrong one is an error without a reload', async () => {
    const page = await open();
    let wrong = 1;
    page.live.answer = url =>
      url.pathname === '/api/library/reports' && wrong-- > 0
        ? { organization: HERE(BETA) }
        : { organization: HERE(ACME) };
    let since = page.requests.length;
    await press(page, 'refresh-reports');
    assert.equal(asked(page, '/api/library/reports?', since).length, 2);
    assert.equal(page.node('report-list').children.length, 2);
    assert.equal(page.reloads(), 0);

    page.live.answer = { organization: HERE(BETA) };
    since = page.requests.length;
    await press(page, 'refresh-reports');
    assert.equal(asked(page, '/api/library/reports?', since).length, 2, 'asked again only once');
    assert.equal(page.reloads(), 0);
    assert.match(page.node('report-list').textContent, /The answer was not for Acme/);
    assert.doesNotMatch(page.node('report-list').textContent, /Checkout code review/);
  });

  it('Scenario: Given the local server refuses an answer because the organization changed (409), when the status names another, then the page loads again; when it does not, its reason shows', async () => {
    const page = await open();
    page.live.route = request =>
      request.url.startsWith('/api/library/')
        ? reply(
            { error: 'Another organization was opened meanwhile.', code: 'organization_changed' },
            { status: 409 },
          )
        : undefined;
    await press(page, 'refresh-reports');
    assert.equal(page.reloads(), 0);
    assert.match(page.node('report-list').textContent, /Another organization was opened meanwhile/);
    page.live.status = { state: 'signed_in', organization: { active: BETA } };
    await press(page, 'refresh-reports');
    assert.equal(page.reloads(), 1);
  });

  it('Scenario: Given a page left open after a switch or a sign-out in another window, when a report is deleted, then nothing is deleted and the page loads again', async () => {
    for (const status of [
      { state: 'signed_in', organization: { active: BETA } },
      { state: 'signed_out' },
    ]) {
      const page = await open();
      page.live.status = status;
      buttonIn(page.node('report-list').children[0], 'Delete…').click();
      await page.flush();
      assert.match(page.confirmations.at(-1), /Everyone in Acme loses access to it\./);
      assert.equal(
        page.requests.some(request => request.method === 'DELETE'),
        false,
        status.state,
      );
      assert.equal(page.reloads(), 1);
    }
  });

  it('Scenario: Given a review that runs in this window, when an answer is for another organization, then its rows are not shown and the page does not load again before the review ends', async () => {
    const page = await open();
    page.sockets[0].open();
    await page.flush();
    // What shared-organizations.js waits for: the shell says when a review starts and ends.
    const contexts = page.events('threatlint:context');
    page.node('start-run').click();
    await page.flush();
    assert.equal(contexts.at(-1).running, true);
    assert.equal(page.sockets[0].sent.at(-1).action, 'run_pipeline');
    page.live.answer = { organization: HERE(BETA) };
    page.live.status = { state: 'signed_in', organization: { active: BETA } };
    await press(page, 'refresh-reports');
    assert.equal(page.reloads(), 0);
    assert.match(page.node('report-list').textContent, /loads again when the review that is/);
    page.sockets[0].receive({ type: 'pipeline_complete', status: 'complete' });
    assert.equal(contexts.at(-1).running, false);
    await press(page, 'refresh-reports');
    assert.equal(page.reloads(), 1);
  });

  it('Scenario: Given one report opened from a list after a switch, when its answer names another organization, then the reader does not open', async () => {
    const page = await open();
    page.live.route = request =>
      request.url === '/api/library/reports/r2'
        ? reply({ ...THEIRS, markdown: '# Secret', findings: [], organization: HERE(BETA) })
        : undefined;
    page.live.status = { state: 'signed_in', organization: { active: BETA } };
    buttonIn(page.node('report-list').children[1], 'Read report ↗').click();
    await page.flush();
    assert.equal(page.reloads(), 1);
    assert.equal(Boolean(page.node('report-dialog').open), false);
  });
});

describe('Feature: This computer shows the reports saved here', () => {
  it('Scenario: Given Acme open, when This computer is chosen, then the count, both lists and their files are asked for with on=computer and shown as a local library, until Acme is chosen', async () => {
    const page = await open({ organization: { ...ACME, role: 'viewer' } });
    assert.equal(shown(page, 'library-place'), true);
    assert.equal(page.node('library-place-organization').textContent, 'Acme');
    assert.equal(page.node('library-place-organization').getAttribute('aria-pressed'), 'true');
    page.node('library-mine').checked = true;
    let since = page.requests.length;
    await press(page, 'library-place-computer');
    const urls = asked(page, '/api/library/', since).map(request => request.url);
    assert.deepEqual(urls, [
      '/api/library/facets?on=computer',
      '/api/library/findings?on=computer&offset=0&limit=50',
      '/api/library/reports?on=computer&offset=0&limit=50',
    ]);
    assert.equal(page.node('library-place-computer').getAttribute('aria-pressed'), 'true');
    assert.equal(page.node('library-place-organization').getAttribute('aria-pressed'), 'false');
    assert.match(summary(page), /saved on this computer, from every workspace\.$/);
    assert.equal(shown(page, 'findings-owner-heading'), false);
    assert.equal(shown(page, 'library-mine-filter'), false);
    assert.equal(asked(page, '/api/shared-library').length, 0);

    since = page.requests.length;
    await press(page, 'library-place-organization');
    assert.equal(
      asked(page, '/api/library/', since).some(request => /on=/.test(request.url)),
      false,
    );
    assert.match(summary(page), /shared with everyone in Acme\.$/);
  });

  it('Scenario: Given This computer, when a report is deleted, then only the copy here is, and the question says so', async () => {
    const page = await open();
    await press(page, 'library-place-computer');
    const since = page.requests.length;
    buttonIn(page.node('report-list').children[0], 'Delete…').click();
    await page.flush();
    assert.equal(
      page.confirmations.at(-1),
      'Delete "Payments threat model"? This deletes the copy on this computer. If it was shared, Acme keeps its copy. Downloaded copies and tracker attachments will remain.',
    );
    assert.equal(
      page.after(since).find(request => request.method === 'DELETE').url,
      '/api/library/reports/r1?on=computer',
    );
  });

  it('Scenario: Given Acme’s rows, when This computer is chosen and has not answered yet, then none of them is left under its name', async () => {
    const page = await open();
    assert.equal(page.node('report-list').children.length, 2);
    page.live.route = request =>
      request.url.includes('on=computer') ? new Promise(() => {}) : undefined;
    await press(page, 'library-place-computer');
    assert.equal(page.node('findings-rows').children.length, 0);
    assert.doesNotMatch(page.node('report-list').textContent, /Checkout code review/);
  });

  it('Scenario: Given the web portal, when its profile names an organization, then it is not one of a team library: no This computer, no on=computer', async () => {
    const page = await open({ web: true, answer: {} });
    assert.equal(shown(page, 'library-place'), false);
    assert.doesNotMatch(summary(page), /Acme/);
    await press(page, 'library-place-computer');
    assert.equal(
      asked(page, '/api/library/').some(request => /on=/.test(request.url)),
      false,
    );
  });

  it('Scenario: Given an empty library, when this computer does not share, then the page does not promise that a review appears there; when it shares, it says so as before', async () => {
    for (const [sharing, promised] of [
      ['on', true],
      ['viewer', false],
      ['ask', false],
      ['off', false],
      ['suspended', false],
    ]) {
      const page = await open({ sharing, reports: [], findings: [] });
      for (const id of ['findings-empty', 'report-list']) {
        const said = page.node(id).textContent;
        assert.equal(/Run a specialist from Review code/.test(said), promised, `${id} ${sharing}`);
        assert.equal(
          said.includes(
            'There are no reports from Acme to show. Your own reports are under This computer.',
          ),
          !promised,
          `${id} ${sharing}`,
        );
      }
      await press(page, 'library-place-computer');
      assert.match(page.node('report-list').textContent, /Every report saved on this computer/);
    }
  });

  it('Scenario: Given the email code library, or no open organization, when the page opens, then there is no This computer', async () => {
    const page = await open({ organization: null, answer: {} });
    assert.equal(shown(page, 'library-place'), false);
    assert.match(summary(page), /shared with every member of your team’s library\.$/);
    await press(page, 'library-place-computer');
    assert.equal(
      asked(page, '/api/library/').some(request => /on=/.test(request.url)),
      false,
    );
  });

  for (const [reason, why] of [
    ['viewer', 'you are a viewer there'],
    ['ask', 'you have not chosen yet whether to share'],
    ['off', 'sharing from this computer is off'],
    ['suspended', 'Acme is suspended'],
    ['on', 'they were made before you shared with Acme, or for another organization'],
  ])
    it(`Scenario: Given reports here that Acme does not have (${reason}), when the notice shows, then its button opens This computer`, async () => {
      const notice = `3 reports on this computer are not in Acme's library: ${why}. Choose This computer to see them.`;
      const page = await open({
        answer: { organization: HERE(ACME), notice, notHere: { count: 3, reason } },
      });
      for (const id of ['library-notice', 'findings-notice']) {
        assert.equal(shown(page, id), true);
        assert.equal(page.node(id).textContent, `${notice} Show this computer’s reports`);
      }
      buttonIn(page.node('library-notice'), 'Show this computer’s reports').click();
      await page.flush();
      assert.equal(page.node('library-place-computer').getAttribute('aria-pressed'), 'true');
      assert.equal(page.document.activeElement, page.node('library-place-computer'));
      assert.equal(shown(page, 'library-notice'), false);
    });

  it('Scenario: Given a notice about something else, when it shows, then it offers nothing', async () => {
    const notice = 'Acme cannot be reached. Showing your reports for Acme that are saved here.';
    const page = await open({ answer: { organization: HERE(ACME), notice } });
    assert.equal(page.node('library-notice').textContent, notice);
    assert.equal(page.node('library-notice').children.length, 0);
  });
});

describe('Feature: a copy that is only on this computer is shown as that', () => {
  const NOTICE = 'This report is on this computer only.';
  const LOCAL = report({
    id: 'r9',
    title: 'MobSF import',
    owner: null,
    mine: undefined,
    sessionId: 's1',
    previewUrl: '/api/library/reports/r9',
  });

  it('Scenario: Given a scan import’s Show findings for a report Acme does not have, when the table shows it, then the notice is there and nobody is named as its owner', async () => {
    const page = await open({
      findings: [finding(LOCAL)],
      answer: url => ({
        organization: HERE(ACME),
        ...(url.searchParams.get('report') === 'r9' ? { onlyHere: true, notice: NOTICE } : {}),
      }),
    });
    page.emit('threatlint:show-findings', { reportId: 'r9', section: 'findings' });
    await page.flush();
    assert.equal(page.node('findings-notice').textContent, NOTICE);
    const [row] = page.node('findings-rows').children;
    assert.equal(row.children[6].textContent, 'On this computer only');
    assert.equal(page.reloads(), 0);
  });

  it('Scenario: Given the reader opens such a copy, when it shows, then the notice, no owner, the actions of a saved copy and a delete of this copy are there', async () => {
    const page = await open({
      route: request =>
        request.method === 'GET' && request.url === '/api/library/reports/r9'
          ? reply({
              ...LOCAL,
              markdown: '# Report',
              findings: [{ id: 'M-1', title: 'One', severity: 'HIGH', body: '' }],
              organization: HERE(ACME),
              onlyHere: true,
              notice: NOTICE,
            })
          : undefined,
    });
    page.emit('threatlint:open-report', { reportId: 'r9' });
    await page.flush();
    assert.equal(page.node('report-dialog').open, true);
    const said = page.node('report-quality').textContent;
    assert.match(said, /This report is on this computer only\./);
    assert.doesNotMatch(said, /Saved by|Yours|another computer/);
    assert.equal(shown(page, 'report-ask'), true);
    const since = page.requests.length;
    buttonIn(page.node('report-quality'), 'Delete this copy…').click();
    await page.flush();
    assert.match(
      page.confirmations.at(-1),
      /^Delete "MobSF import"\? This deletes the copy on this/,
    );
    assert.equal(
      page.after(since).find(request => request.method === 'DELETE').url,
      '/api/library/reports/r9?on=computer',
    );
    assert.equal(page.node('report-dialog').open, false);
  });
});
