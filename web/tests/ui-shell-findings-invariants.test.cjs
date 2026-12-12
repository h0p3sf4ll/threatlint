'use strict';

// The Findings page (web/public/workbench-reports.js): the findings table and the Report library
// from GET /api/library/*, their filters and paging, the owner marks of web mode, the ServiceNow
// upload pill, the threatlint:show-findings and threatlint:open-report { reportId } handoffs, and
// the reader's read-only view of another member's report. Every scenario boots the real app.js
// with its modules against the fake DOM and drives it only through the page.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { descendants } = require('./helpers/dom.cjs');
const { bootShell, buttonIn, reply } = require('./helpers/shell-fixture.cjs');

const SESSION = { id: 's1', repoPath: '/repos/payments-api', reportCount: 0 };
const CREATED = Date.parse('2026-03-04T05:06:07.000Z');
const FIRST_PAGE = 'offset=0&limit=50';
const day = value =>
  new Date(value).toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });

/** A LibraryReport (section 2 of the build contract); the viewer's own unless overridden. */
function libraryReport(overrides = {}) {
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
    severityCounts: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0, UNSPECIFIED: 0 },
    owner: null,
    mine: true,
    formats: { md: true, pdf: true, docx: false },
    mdUrl: `/api/library/reports/${id}/md`,
    pdfUrl: `/api/library/reports/${id}/pdf`,
    docxUrl: null,
    previewUrl: `/api/report/s1/appsec-threat-modeler/${CREATED}/json`,
    sessionId: 's1',
    upload: null,
    quality: { status: 'pass', issueCount: 0 },
    ...overrides,
  };
}

/** A LibraryFinding of `report`. */
function libraryFinding(report, overrides = {}) {
  return {
    reportId: report.id,
    id: 'TM-001',
    title: 'Unauthenticated refund endpoint',
    severity: 'HIGH',
    confidence: 'CONFIRMED',
    disposition: 'TRUE POSITIVE',
    unverified: false,
    rule: '',
    cwe: 'CWE-306',
    scanner: '',
    location: 'src/refunds.js:41',
    fingerprint: 'f1',
    report: {
      id: report.id,
      title: report.title,
      sourceKind: report.sourceKind,
      sourceLabel: report.sourceLabel,
      createdAt: report.createdAt,
      owner: report.owner,
      mine: report.mine,
      previewUrl: report.previewUrl,
    },
    ...overrides,
  };
}

/** The reader payload of `report`: the library fields plus markdown and full findings. */
function readerPayload(report, findings) {
  return { ...report, markdown: '# Report', summary: '', findings, quality: { issues: [] } };
}

const MINE = libraryReport();
const THEIRS = libraryReport({
  id: 'r2',
  title: 'Checkout code review',
  agentId: 'appsec-fp-reviewer',
  sourceKind: 'scan-import',
  sourceLabel: 'MobSF import',
  owner: { id: 'u2', name: 'Dana Example' },
  mine: false,
  previewUrl: '/api/library/reports/r2',
  sessionId: null,
});
const WEB = { id: 'u1', company: { name: 'Contoso', slug: 'contoso' } };

/** Requests whose path starts with `path`, as "METHOD url". */
const requested = (f, path, since = 0) =>
  f
    .after(since)
    .filter(item => item.url.startsWith(path))
    .map(item => `${item.method} ${item.url}`);
const rowTexts = f =>
  f.node('findings-rows').children.map(row => row.children.map(cell => cell.textContent));
const buttonsIn = (container, text) =>
  descendants(container, item => item.localName === 'button' && item.textContent === text);

/** Boots on the Findings page with the given library. */
function bootFindings(library, options = {}) {
  return bootShell({
    sessions: [SESSION],
    lastSession: 's1',
    library,
    hash: '#reports',
    ...options,
  });
}

/** A promise with its resolve, to hold an answer back. */
function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

describe('Feature: the findings table lists every finding of the library', () => {
  it(
    'Scenario: Given library findings on the desktop, when the Findings page opens, then each ' +
      'row shows ID, finding and location, severity, disposition, source, report and date, ' +
      'with no Owner column, and the status counts them',
    async () => {
      const unverified = libraryFinding(MINE, {
        id: 'TM-002',
        title: 'Weak session secret',
        severity: 'odd',
        unverified: true,
        location: null,
      });
      const none = libraryFinding(MINE, { id: 'TM-003', title: '', disposition: '' });
      const f = await bootFindings({
        reports: [MINE],
        findings: [libraryFinding(MINE), unverified, none],
      });
      assert.equal(f.node('findings-table').hidden, false);
      assert.equal(f.node('findings-owner-heading').hidden, true);
      assert.equal(f.node('findings-mine-filter').hidden, true);
      assert.equal(f.node('findings-empty').hidden, true);
      assert.deepEqual(rowTexts(f), [
        [
          'TM-001',
          'Unauthenticated refund endpointsrc/refunds.js:41',
          'HIGH',
          'TRUE POSITIVE',
          'Threat model',
          'Payments threat model',
          day(CREATED),
        ],
        [
          'TM-002',
          'Weak session secret',
          'odd',
          'TRUE POSITIVE · UNVERIFIED',
          'Threat model',
          'Payments threat model',
          day(CREATED),
        ],
        [
          'TM-003',
          'TM-003src/refunds.js:41',
          'HIGH',
          'None',
          'Threat model',
          'Payments threat model',
          day(CREATED),
        ],
      ]);
      const badges = f.node('findings-rows').querySelectorAll('.severity-badge');
      assert.deepEqual(
        badges.map(badge => badge.className),
        [
          'severity-badge severity-HIGH',
          'severity-badge severity-UNSPECIFIED',
          'severity-badge severity-HIGH',
        ],
      );
      // Each finding opens from a real button in its row, never a clickable row.
      for (const row of f.node('findings-rows').children) {
        assert.equal(descendants(row, item => item.localName === 'button').length, 1);
      }
      assert.equal(f.node('findings-status').textContent, 'Showing 3 of 3 findings.');
      assert.equal(f.node('findings-more').hidden, true);
    },
  );

  it(
    'Scenario: Given web mode, when the Findings page opens, then the Owner column, the Only ' +
      'mine boxes and the summary appear, and only the viewer’s own rows carry Yours',
    async () => {
      const facets = { reports: 2, findings: 2, mine: { reports: 1, findings: 1 } };
      const f = await bootFindings(
        {
          reports: [MINE, THEIRS],
          findings: [libraryFinding(MINE), libraryFinding(THEIRS, { id: 'MOB-1' })],
          facets,
        },
        { profile: WEB },
      );
      assert.equal(f.node('findings-owner-heading').hidden, false);
      assert.equal(f.node('findings-mine-filter').hidden, false);
      assert.equal(f.node('library-mine-filter').hidden, false);
      const owners = f.node('findings-rows').children.map(row => row.children[6].textContent);
      assert.deepEqual(owners, ['Unknown ownerYours', 'Dana Example']);
      assert.equal(
        f.node('reports-workspace').textContent,
        '2 findings in 2 reports shared with everyone at Contoso · yours: 1 finding in 1 report.',
      );
      assert.equal(f.node('report-nav-count').textContent, '2');
    },
  );

  it(
    'Scenario: Given the filters, when each changes, then the next request carries exactly the ' +
      'filled ones, typing reloads only once it pauses and Enter reloads at once',
    async () => {
      const f = await bootFindings({ reports: [MINE] }, { profile: WEB });
      let since = f.requests.length;
      f.node('findings-severity').value = 'CRITICAL';
      f.node('findings-severity').dispatchEvent(new Event('change'));
      f.node('findings-disposition').value = 'UNVERIFIED';
      f.node('findings-disposition').dispatchEvent(new Event('change'));
      f.node('findings-source').value = 'scan-import';
      f.node('findings-source').dispatchEvent(new Event('change'));
      f.node('findings-mine').checked = true;
      f.node('findings-mine').dispatchEvent(new Event('change'));
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?severity=CRITICAL&${FIRST_PAGE}`,
        `GET /api/library/findings?severity=CRITICAL&disposition=UNVERIFIED&${FIRST_PAGE}`,
        'GET /api/library/findings?severity=CRITICAL&disposition=UNVERIFIED&source=scan-import&' +
          FIRST_PAGE,
        'GET /api/library/findings?severity=CRITICAL&disposition=UNVERIFIED&source=scan-import&' +
          `mine=1&${FIRST_PAGE}`,
      ]);
      f.node('findings-disposition').value = 'NONE';
      f.node('findings-severity').value = '';
      f.node('findings-source').value = '';
      f.node('findings-mine').checked = false;
      since = f.requests.length;
      f.node('findings-search').value = ' refund & co ';
      f.node('findings-search').dispatchEvent(new Event('input'));
      f.node('findings-search').dispatchEvent(new Event('input'));
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), []);
      const searches = f.timers.filter(timer => timer.delay === 300);
      assert.equal(searches.length, 2, 'each keystroke restarts the pause');
      searches.at(-1).callback();
      await f.flush();
      const query = `q=refund%20%26%20co&disposition=NONE&${FIRST_PAGE}`;
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${query}`,
      ]);
      since = f.requests.length;
      f.submit('findings-filters');
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${query}`,
      ]);
    },
  );

  it(
    'Scenario: Given the desktop, when Only mine is ticked anyway, then no request asks for ' +
      'mine, since every desktop report is the viewer’s own',
    async () => {
      const f = await bootFindings({ reports: [MINE] });
      const since = f.requests.length;
      f.node('findings-mine').checked = true;
      f.node('findings-mine').dispatchEvent(new Event('change'));
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${FIRST_PAGE}`,
      ]);
    },
  );

  it(
    'Scenario: Given a filter changed while the previous answer is on its way, when the older ' +
      'answer arrives last, then it is dropped and the table shows the newer one',
    async () => {
      const slow = deferred();
      const older = libraryFinding(MINE, { id: 'OLD-1', title: 'Older answer' });
      const newer = libraryFinding(MINE, { id: 'NEW-1', title: 'Newer answer' });
      const route = request => {
        if (request.url === `/api/library/findings?severity=LOW&${FIRST_PAGE}`) return slow.promise;
        if (request.url === `/api/library/findings?severity=HIGH&${FIRST_PAGE}`)
          return reply({ findings: [newer], total: 1, offset: 0, limit: 50 });
        return undefined;
      };
      const f = await bootFindings({ reports: [MINE] }, { route });
      f.node('findings-severity').value = 'LOW';
      f.node('findings-severity').dispatchEvent(new Event('change'));
      f.node('findings-severity').value = 'HIGH';
      f.node('findings-severity').dispatchEvent(new Event('change'));
      await f.flush();
      slow.resolve(reply({ findings: [older], total: 1, offset: 0, limit: 50 }));
      await f.flush();
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['NEW-1'],
      );
    },
  );

  it(
    'Scenario: Given more findings than a page, when Load more is chosen, then the next ' +
      'offset is requested, its rows are appended, the first new row takes the focus and the ' +
      'button goes once every finding is shown',
    async () => {
      const findings = ['A-1', 'A-2', 'A-3'].map(id => libraryFinding(MINE, { id, title: id }));
      const route = request => {
        if (request.url === `/api/library/findings?${FIRST_PAGE}`)
          return reply({ findings: findings.slice(0, 2), total: 3, offset: 0, limit: 50 });
        if (request.url === '/api/library/findings?offset=2&limit=50')
          return reply({ findings: findings.slice(2), total: 3, offset: 2, limit: 50 });
        return undefined;
      };
      const f = await bootFindings({ reports: [MINE] }, { route });
      assert.equal(f.node('findings-status').textContent, 'Showing 2 of 3 findings.');
      assert.equal(f.node('findings-more').hidden, false);
      const since = f.requests.length;
      f.node('findings-more').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        'GET /api/library/findings?offset=2&limit=50',
      ]);
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['A-1', 'A-2', 'A-3'],
      );
      assert.equal(f.node('findings-more').hidden, true);
      assert.equal(f.node('findings-status').textContent, 'Showing 3 of 3 findings.');
      const third = descendants(
        f.node('findings-rows').children[2],
        item => item.localName === 'button',
      )[0];
      assert.equal(f.document.activeElement, third);
    },
  );

  it(
    'Scenario: Given the findings request fails, when the page opens and then Load more fails, ' +
      'then the failure is shown with a retry, and rows already shown stay with the reason',
    async () => {
      let fail = true;
      const route = request => {
        if (request.url === `/api/library/findings?${FIRST_PAGE}`)
          return fail
            ? reply({ error: 'The report library database is unavailable.' }, { status: 503 })
            : reply({ findings: [libraryFinding(MINE)], total: 2, offset: 0, limit: 50 });
        if (request.url === '/api/library/findings?offset=1&limit=50')
          return reply({ error: 'Gateway timeout.' }, { status: 504 });
        return undefined;
      };
      const f = await bootFindings({ reports: [MINE] }, { route });
      assert.equal(f.node('findings-table').hidden, true);
      assert.equal(f.node('findings-status').textContent, 'The findings could not be loaded.');
      assert.equal(f.node('findings-status').classList.contains('library-error'), true);
      assert.match(
        f.node('findings-empty').textContent,
        /Findings could not be loaded\.Could not load findings: The report library database is unavailable\./,
      );
      fail = false;
      buttonIn(f.node('findings-empty'), 'Try again').click();
      await f.flush();
      assert.equal(f.node('findings-empty').hidden, true);
      assert.equal(rowTexts(f).length, 1);
      f.node('findings-more').click();
      await f.flush();
      assert.equal(rowTexts(f).length, 1);
      assert.equal(
        f.node('findings-status').textContent,
        'Could not load more findings: Gateway timeout.',
      );
      assert.equal(f.node('findings-more').hidden, false, 'Load more stays to retry');
    },
  );

  it(
    'Scenario: Given no finding matches the filters, when the table renders, then it says so ' +
      'and Clear filters clears every filter and reloads',
    async () => {
      const f = await bootFindings({ reports: [MINE] });
      f.node('findings-severity').value = 'CRITICAL';
      f.node('findings-severity').dispatchEvent(new Event('change'));
      await f.flush();
      assert.match(f.node('findings-empty').textContent, /No findings match these filters\./);
      const since = f.requests.length;
      buttonIn(f.node('findings-empty'), 'Clear filters').click();
      await f.flush();
      assert.equal(f.node('findings-severity').value, '');
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${FIRST_PAGE}`,
      ]);
    },
  );

  it(
    'Scenario: Given the facets request fails, when the page boots, then the nav count shows a ' +
      'dash with the reason instead of a stale number',
    async () => {
      const route = request =>
        request.url === '/api/library/facets'
          ? reply({ error: 'Sign in again.' }, { status: 403 })
          : undefined;
      const f = await bootShell({ route });
      assert.equal(f.node('report-nav-count').textContent, '–');
      assert.equal(
        f.node('report-nav-count').getAttribute('title'),
        'The findings count could not be loaded: Sign in again.',
      );
    },
  );
});

describe('Feature: a finding opens its report in the reader, at that finding', () => {
  it(
    'Scenario: Given the viewer’s own finding, when its row is chosen, then the reader loads ' +
      'the report’s reader URL, opens on the Findings tab and focuses that finding’s card',
    async () => {
      const findings = [
        { id: 'TM-000', title: 'Other', severity: 'LOW', body: 'b' },
        { id: 'TM-001', title: 'Unauthenticated refund endpoint', severity: 'HIGH', body: 'b' },
      ];
      const route = request =>
        request.url === MINE.previewUrl ? reply(readerPayload(MINE, findings)) : undefined;
      const f = await bootFindings(
        { reports: [MINE], findings: [libraryFinding(MINE)] },
        { route },
      );
      const since = f.requests.length;
      buttonIn(f.node('findings-rows'), 'Unauthenticated refund endpoint').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/report/', since), [`GET ${MINE.previewUrl}`]);
      assert.equal(f.node('report-dialog').open, true);
      assert.equal(f.node('report-tab-findings').classList.contains('active'), true);
      // The review overview has re-rendered the cards since the reader opened: the mark and the
      // focus moved to the replacement card.
      assert.deepEqual(requested(f, '/api/intelligence/overview', since), [
        'GET /api/intelligence/overview?sessionId=s1',
      ]);
      const cards = f.node('report-findings').children;
      assert.equal(cards[1].getAttribute('aria-current'), 'true');
      assert.equal(cards[0].getAttribute('aria-current'), null);
      assert.equal(f.document.activeElement, cards[1]);
      // The viewer's own report keeps its actions.
      assert.equal(f.node('report-ask').hidden, false);
      assert.equal(buttonsIn(cards[1], 'Triage finding').length, 1);
    },
  );

  it(
    'Scenario: Given the review overview still on its way, when a finding’s row is chosen, ' +
      'then its card is scrolled into view as the reader opens',
    async () => {
      const findings = [{ id: 'TM-001', title: 'Refund', severity: 'HIGH', body: 'b' }];
      const held = deferred();
      const route = request => {
        if (request.url === MINE.previewUrl) return reply(readerPayload(MINE, findings));
        if (request.url.startsWith('/api/intelligence/overview')) return held.promise;
        return undefined;
      };
      const f = await bootFindings(
        { reports: [MINE], findings: [libraryFinding(MINE)] },
        { route },
      );
      buttonIn(f.node('findings-rows'), 'Unauthenticated refund endpoint').click();
      await f.flush();
      const [card] = f.node('report-findings').children;
      assert.equal(card.scrolled, true);
      assert.equal(f.document.activeElement, card);
    },
  );

  it(
    'Scenario: Given a finding the report no longer holds, when its row is chosen, then every ' +
      'finding is shown and a toast says the finding was not found',
    async () => {
      const route = request =>
        request.url === MINE.previewUrl ? reply(readerPayload(MINE, [])) : undefined;
      const f = await bootFindings(
        { reports: [MINE], findings: [libraryFinding(MINE)] },
        { route },
      );
      buttonIn(f.node('findings-rows'), 'Unauthenticated refund endpoint').click();
      await f.flush();
      assert.equal(f.node('report-dialog').open, true);
      assert.equal(
        f.toast(),
        "TM-001 is not among this report's parsed findings; every finding is shown.",
      );
    },
  );

  it(
    'Scenario: Given another member’s report, when it opens in the reader, then everything ' +
      'that needs the report in the viewer’s own Workbench is hidden, the reader says why, and ' +
      'no review overview is requested',
    async () => {
      const finding = {
        id: 'MOB-1',
        title: 'Cleartext traffic',
        severity: 'HIGH',
        disposition: 'FALSE POSITIVE',
        body: '**Scanner origin**: semgrep',
      };
      const route = request =>
        request.url === THEIRS.previewUrl ? reply(readerPayload(THEIRS, [finding])) : undefined;
      const f = await bootFindings(
        { reports: [MINE, THEIRS], findings: [libraryFinding(THEIRS, { id: 'MOB-1' })] },
        { route, profile: WEB },
      );
      const since = f.requests.length;
      buttonIn(f.node('findings-rows'), 'Unauthenticated refund endpoint').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/', since), [`GET ${THEIRS.previewUrl}`]);
      assert.equal(f.node('report-dialog').open, true);
      assert.equal(f.node('report-ask').hidden, true);
      assert.equal(f.node('report-attach-review').hidden, true);
      assert.equal(f.node('report-resolve-selected').hidden, true);
      assert.equal(f.node('download-onepager').classList.contains('hidden'), true);
      assert.equal(f.node('download-md').href, '/api/library/reports/r2/md');
      const card = f.node('report-findings').children[0];
      assert.deepEqual(
        descendants(card, item => ['button', 'a', 'input'].includes(item.localName)),
        [],
      );
      assert.match(
        f.node('report-quality').textContent,
        /Saved by Dana Example\. Asking, triage, tuning, tickets, ServiceNow attachments and one pagers run in the owner's Workbench/,
      );
    },
  );
});

describe('Feature: the Report library marks owners, uploads and what the viewer may delete', () => {
  it(
    'Scenario: Given web mode, when the library renders, then each card names its owner, only ' +
      'the viewer’s own says Yours, and Delete shows for own reports, and for others only to ' +
      'a member who manages findings',
    async () => {
      const library = { reports: [MINE, THEIRS] };
      const manager = await bootFindings(library, { profile: WEB });
      const [own, other] = manager.node('report-list').children;
      assert.match(own.textContent, /Unknown ownerYours/);
      assert.match(other.textContent, /Dana Example/);
      assert.doesNotMatch(other.textContent, /Yours/);
      assert.equal(buttonsIn(own, 'Delete…').length, 1);
      assert.equal(buttonsIn(other, 'Delete…').length, 1);
      const member = await bootFindings(library, {
        profile: WEB,
        beforeShell: window => {
          window.ThreatlintProfile.permissions.manageFindings = false;
        },
      });
      const [mine, theirs] = member.node('report-list').children;
      assert.equal(buttonsIn(mine, 'Delete…').length, 1);
      assert.equal(buttonsIn(theirs, 'Delete…').length, 0);
    },
  );

  it(
    'Scenario: Given another member’s report, when a manager deletes it after confirming, ' +
      'then the confirmation names the owner and the company and the library DELETE is sent',
    async () => {
      const f = await bootFindings({ reports: [THEIRS] }, { profile: WEB, confirm: true });
      buttonIn(f.node('report-list'), 'Delete…').click();
      await f.flush();
      assert.equal(
        f.confirmations.at(-1),
        'Delete "Checkout code review" from the report library? It was saved by Dana Example. ' +
          'Everyone at Contoso loses access to it. Downloaded copies and tracker attachments will remain.',
      );
      assert.deepEqual(requested(f, '/api/library/reports/r2'), ['DELETE /api/library/reports/r2']);
    },
  );

  it(
    'Scenario: Given a failed delete, when it is confirmed, then the toast names the report ' +
      'and the reason, and the button is usable again',
    async () => {
      const route = request =>
        request.method === 'DELETE'
          ? reply({ error: 'Only the owner can delete this report.' }, { status: 403 })
          : undefined;
      const f = await bootFindings({ reports: [MINE] }, { route, confirm: true });
      const remove = buttonIn(f.node('report-list'), 'Delete…');
      remove.click();
      await f.flush();
      assert.equal(
        f.toast(),
        'Could not delete "Payments threat model": Only the owner can delete this report.',
      );
      assert.equal(remove.disabled, false);
    },
  );

  // [upload, pill text, pill class, the reason line or null]
  const UPLOADS = [
    [null, null, null, null],
    [
      {
        state: 'succeeded',
        records: [{ number: 'ISST0035859', state: 'succeeded' }],
        message: 'Uploaded to ISST0035859.',
      },
      'Uploaded to ISST0035859',
      'operations-pill is-connected',
      null,
    ],
    [
      {
        state: 'failed',
        records: [
          {
            number: 'ISST0035859',
            state: 'failed',
            message:
              'Could not upload the report to ISST0035859: ServiceNow refused the attachment (HTTP 403). Ask your ServiceNow administrator for attachment rights.',
          },
        ],
        message: 'Not uploaded to ISST0035859.',
      },
      'Not uploaded to ISST0035859',
      'operations-pill is-failed',
      'Could not upload the report to ISST0035859: ServiceNow refused the attachment (HTTP 403). Ask your ServiceNow administrator for attachment rights.',
    ],
    [
      {
        state: 'failed',
        records: [
          { number: 'AVIT0001', state: 'succeeded' },
          { number: 'AVIT0002', state: 'failed' },
        ],
        message: 'Uploaded to AVIT0001; AVIT0002 failed: token expired.',
      },
      'Uploaded to AVIT0001 · Not uploaded to AVIT0002',
      'operations-pill is-failed',
      'Uploaded to AVIT0001; AVIT0002 failed: token expired.',
    ],
    [
      { state: 'uploading', records: [{ number: 'SCTASK0001', state: 'uploading' }], message: '' },
      'Uploading to SCTASK0001…',
      'operations-pill is-running',
      null,
    ],
  ];

  it(
    'Scenario: Given each upload of UPLOADS, when the library renders it, then the card shows ' +
      'exactly that pill and reason, and no pill when nothing was to upload',
    async () => {
      const reports = UPLOADS.map(([upload], index) =>
        libraryReport({ id: `u${index}`, title: `Upload ${index}`, upload }),
      );
      const f = await bootFindings({ reports });
      const cards = f.node('report-list').children;
      UPLOADS.forEach(([, text, className, reason], index) => {
        const pills = descendants(cards[index], item =>
          String(item.className).startsWith('operations-pill'),
        );
        assert.deepEqual(
          pills.map(pill => [pill.textContent, pill.className]),
          text ? [[text, className]] : [],
          `upload ${index}`,
        );
        const reasons = descendants(
          cards[index],
          item => item.className === 'library-upload-message',
        );
        assert.deepEqual(
          reasons.map(item => item.textContent),
          reason ? [reason] : [],
          `upload ${index}`,
        );
      });
    },
  );

  it(
    'Scenario: Given the library filters, when they change, then the reports request carries ' +
      'the search, the source and, in web mode, mine; with no match the library says so',
    async () => {
      const f = await bootFindings({ reports: [] }, { profile: WEB });
      const since = f.requests.length;
      f.node('library-source').value = 'scanner-review';
      f.node('library-source').dispatchEvent(new Event('change'));
      f.node('library-search').value = 'checkout';
      f.submit('library-filters');
      f.node('library-mine').checked = true;
      f.node('library-mine').dispatchEvent(new Event('change'));
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/reports', since), [
        `GET /api/library/reports?source=scanner-review&${FIRST_PAGE}`,
        `GET /api/library/reports?q=checkout&source=scanner-review&${FIRST_PAGE}`,
        `GET /api/library/reports?q=checkout&source=scanner-review&mine=1&${FIRST_PAGE}`,
      ]);
      assert.match(f.node('report-list').textContent, /No reports match these filters\./);
    },
  );
});

describe('Feature: other views show the Findings page with threatlint:show-findings', () => {
  it(
    'Scenario: Given show-findings with a reportId, when it arrives on another view, then the ' +
      'Findings page opens, every other filter is cleared and the table asks for that report only',
    async () => {
      const spaced = libraryReport({ id: 'r 1' });
      const f = await bootShell({
        sessions: [SESSION],
        lastSession: 's1',
        library: { reports: [spaced], findings: [libraryFinding(spaced)] },
      });
      f.node('findings-severity').value = 'LOW';
      f.node('findings-search').value = 'stale';
      const since = f.requests.length;
      f.emit('threatlint:show-findings', { reportId: 'r 1', section: 'findings' });
      await f.flush();
      assert.equal(f.replaced.at(-1), '#reports');
      assert.equal(f.node('findings-severity').value, '');
      assert.equal(f.node('findings-search').value, '');
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?report=r%201&${FIRST_PAGE}`,
      ]);
      assert.equal(f.node('findings-report-scope').hidden, false);
      assert.equal(
        f.node('findings-report-name').textContent,
        'Showing only the findings of "Payments threat model".',
      );
      assert.equal(f.node('findings-section').scrolled, true);
      const after = f.requests.length;
      f.node('findings-report-clear').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', after), [
        `GET /api/library/findings?${FIRST_PAGE}`,
      ]);
      assert.equal(f.node('findings-report-scope').hidden, true);
    },
  );

  it(
    'Scenario: Given show-findings for the library, when it arrives, then the Report library ' +
      'is brought into view with that report’s card marked current',
    async () => {
      const other = libraryReport({ id: 'r9', title: 'Other' });
      const f = await bootShell({
        sessions: [SESSION],
        lastSession: 's1',
        library: { reports: [other, MINE] },
      });
      f.emit('threatlint:show-findings', { reportId: 'r1', section: 'library' });
      await f.flush();
      assert.equal(f.node('report-library').scrolled, true);
      const cards = f.node('report-list').children;
      assert.deepEqual(
        cards.map(card => card.getAttribute('aria-current')),
        [null, 'true'],
      );
      assert.equal(cards[1].scrolled, true);
    },
  );

  it(
    'Scenario: Given show-findings whose reportId is not a string of at most 200 characters, ' +
      'when it arrives, then the Findings page shows every finding',
    async () => {
      for (const reportId of [42, '', '   ', 'x'.repeat(201), { toString: () => 'r1' }]) {
        const f = await bootShell({ library: { reports: [MINE] } });
        const since = f.requests.length;
        f.emit('threatlint:show-findings', { reportId });
        await f.flush();
        assert.deepEqual(
          requested(f, '/api/library/findings', since),
          [`GET /api/library/findings?${FIRST_PAGE}`],
          String(reportId).slice(0, 20),
        );
        assert.equal(f.node('findings-report-scope').hidden, true);
      }
    },
  );

  it(
    'Scenario: Given the Findings page already shown, when a card’s View findings is chosen, ' +
      'then only the findings table reloads, so the library keeps the pages it loaded',
    async () => {
      const f = await bootFindings({ reports: [MINE], findings: [libraryFinding(MINE)] });
      const since = f.requests.length;
      buttonIn(f.node('report-list'), 'View findings').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/', since), [
        `GET /api/library/findings?report=r1&${FIRST_PAGE}`,
      ]);
    },
  );
});

describe('Feature: threatlint:open-report also opens a report by its library id', () => {
  it(
    'Scenario: Given open-report with a reportId and another workspace, when it arrives, then ' +
      'the library reader URL is requested and no workspace is opened',
    async () => {
      const route = request =>
        request.url === '/api/library/reports/r%2F2' ? reply(readerPayload(THEIRS, [])) : undefined;
      const f = await bootShell({ sessions: [SESSION], lastSession: 's1', route });
      const since = f.requests.length;
      f.emit('threatlint:open-report', {
        reportId: 'r/2',
        sessionId: 's9',
        previewUrl: '/api/report/elsewhere/json',
      });
      await f.flush();
      assert.deepEqual(
        f
          .after(since)
          .filter(item => !item.url.startsWith('/api/library/f'))
          .map(item => item.url),
        ['/api/library/reports?offset=0&limit=50', '/api/library/reports/r%2F2'],
      );
      assert.equal(f.node('report-dialog').open, true);
      assert.equal(f.node('report-reader-title').textContent, 'Checkout code review');
      assert.equal(requested(f, '/api/session/', since).length, 0);
    },
  );

  it(
    'Scenario: Given library reader URLs, when they arrive as previewUrl, then one that stays ' +
      'inside /api/library/reports/ is requested and one that leaves it is not',
    async () => {
      for (const [previewUrl, inside] of [
        ['/api/library/reports/r2', true],
        ['/api/library/reports/../sessions', false],
        ['/api/library/reports/%2e%2e/facets', false],
        ['/api/library/report/r2', false],
      ]) {
        const f = await bootShell({
          route: request =>
            request.url === previewUrl ? reply(readerPayload(THEIRS, [])) : undefined,
        });
        const since = f.requests.length;
        f.emit('threatlint:open-report', { previewUrl });
        await f.flush();
        assert.equal(
          f.after(since).some(item => item.url === previewUrl),
          inside,
          previewUrl,
        );
        assert.equal(f.node('report-dialog').open, inside ? true : undefined, previewUrl);
      }
    },
  );

  it(
    'Scenario: Given open-report with a reportId the library does not hold, when it arrives, ' +
      'then the server’s reason is toasted and the reader stays closed',
    async () => {
      const route = request =>
        request.url === '/api/library/reports/gone'
          ? reply({ error: 'Report not found in the library.' }, { status: 404 })
          : undefined;
      const f = await bootShell({ route });
      f.emit('threatlint:open-report', { reportId: 'gone' });
      await f.flush();
      assert.equal(f.toast(), 'Report not found in the library.');
      assert.equal(f.node('report-dialog').open, undefined);
      assert.equal(f.replaced.at(-1), '#reports');
    },
  );
});
