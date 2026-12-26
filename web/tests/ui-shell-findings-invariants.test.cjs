'use strict';

// The Findings page (web/public/workbench-reports.js): the findings table and the Report library
// from GET /api/library/*, their filters and paging, the owner marks of web mode, the ServiceNow
// upload pill, the threatlint:show-findings and threatlint:open-report { reportId } handoffs, and
// the reader's read-only view of another member's report. Every scenario boots the real app.js
// with its modules against the fake DOM and drives it only through the page.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { descendants } = require('./helpers/dom.cjs');
const { bootShell, buttonIn, reply } = require('./helpers/shell-fixture.cjs');

const SESSION = { id: 's1', repoPath: '/repos/payments-api', reportCount: 0 };
// The page's markup, for what the fake DOM's stand-ins do not carry (their attributes).
const INDEX_HTML = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
const CREATED = Date.parse('2026-03-04T05:06:07.000Z');
const FIRST_PAGE = 'offset=0&limit=50';
// Load more after `shown` rows: the next page starts at the last row shown, one row longer.
const NEXT_PAGE = shown => `offset=${shown - 1}&limit=51`;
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
    foundCount: 1,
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
  agentId: 'appsec-findings-reviewer',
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
      'row shows ID, finding and location, severity, disposition, how often it was found, source, ' +
      'report and date, with no Owner column, and the status counts them',
    async () => {
      const unverified = libraryFinding(MINE, {
        id: 'TM-002',
        title: 'Weak session secret',
        severity: 'odd',
        unverified: true,
        location: null,
        foundCount: 3,
      });
      const none = libraryFinding(MINE, {
        id: 'TM-003',
        title: '',
        disposition: '',
        foundCount: null,
      });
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
          '1',
          'Threat model',
          'Payments threat model',
          day(CREATED),
        ],
        [
          'TM-002',
          'Weak session secret',
          'odd',
          'TRUE POSITIVE · UNVERIFIED',
          'Found again · 3 times',
          'Threat model',
          'Payments threat model',
          day(CREATED),
        ],
        [
          'TM-003',
          'TM-003src/refunds.js:41',
          'HIGH',
          'None',
          'Not counted',
          'Threat model',
          'Payments threat model',
          day(CREATED),
        ],
      ]);
      const badges = [...f.node('findings-rows').querySelectorAll('.severity-badge')];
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
      const owners = f.node('findings-rows').children.map(row => row.children[7].textContent);
      // The viewer's own report with no owner named reads "You", never "Unknown owner".
      assert.deepEqual(owners, ['YouYours', 'Dana Example']);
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
      'page is requested from the last row shown, its new rows are appended, the first new row ' +
      'takes the focus and the button goes once every finding is shown',
    async () => {
      const findings = ['A-1', 'A-2', 'A-3'].map(id => libraryFinding(MINE, { id, title: id }));
      const route = request => {
        if (request.url === `/api/library/findings?${FIRST_PAGE}`)
          return reply({ findings: findings.slice(0, 2), total: 3, offset: 0, limit: 50 });
        if (request.url === `/api/library/findings?${NEXT_PAGE(2)}`)
          return reply({ findings: findings.slice(1), total: 3, offset: 1, limit: 51 });
        return undefined;
      };
      const f = await bootFindings({ reports: [MINE] }, { route });
      assert.equal(f.node('findings-status').textContent, 'Showing 2 of 3 findings.');
      assert.equal(f.node('findings-more').hidden, false);
      const since = f.requests.length;
      f.node('findings-more').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${NEXT_PAGE(2)}`,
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
        if (request.url === `/api/library/findings?${NEXT_PAGE(1)}`)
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
      assert.match(own.textContent, /YouYours/);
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

  // [upload, pill text, pill class, the line under the pill as [text, class] or null]
  const FAILED = 'library-upload-message';
  const WARNING = 'library-upload-message is-warning';
  const NOTE = 'library-upload-message is-note';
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
      [
        'Could not upload the report to ISST0035859: ServiceNow refused the attachment (HTTP 403). Ask your ServiceNow administrator for attachment rights.',
        FAILED,
      ],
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
      ['Uploaded to AVIT0001; AVIT0002 failed: token expired.', FAILED],
    ],
    [
      { state: 'uploading', records: [{ number: 'SCTASK0001', state: 'uploading' }], message: '' },
      'Uploading to SCTASK0001…',
      'operations-pill is-running',
      null,
    ],
    // The report was attached, but a later step failed: the record stays uploaded with a warning,
    // and the message saying what failed shows under the pill.
    [
      {
        state: 'succeeded',
        records: [
          {
            number: 'ISST0035859',
            state: 'succeeded',
            warning: 'ServiceNow refused the summary attachment (HTTP 403).',
          },
        ],
        message:
          'Uploaded to ISST0035859, but ServiceNow refused the summary attachment (HTTP 403).',
      },
      'Uploaded to ISST0035859',
      'operations-pill is-connected',
      [
        'Uploaded to ISST0035859, but ServiceNow refused the summary attachment (HTTP 403).',
        WARNING,
      ],
    ],
    // A message no longer than the pill still lets a record's warning show.
    [
      {
        state: 'succeeded',
        records: [
          {
            number: 'ISST0035860',
            state: 'succeeded',
            warning: 'The record could not be updated (HTTP 500).',
          },
        ],
        message: 'Uploaded to ISST0035860.',
      },
      'Uploaded to ISST0035860',
      'operations-pill is-connected',
      ['The record could not be updated (HTTP 500).', WARNING],
    ],
    [
      {
        state: 'uploading',
        records: [{ number: 'SCTASK0002', state: 'uploading' }],
        message: 'Attaching the report to SCTASK0002, second attempt…',
      },
      'Uploading to SCTASK0002…',
      'operations-pill is-running',
      ['Attaching the report to SCTASK0002, second attempt…', NOTE],
    ],
    [
      {
        state: 'succeeded',
        records: [{ number: 'ISST0035861', state: 'succeeded' }],
        message: `Uploaded to ISST0035861, but ${'x'.repeat(600)}`,
      },
      'Uploaded to ISST0035861',
      'operations-pill is-connected',
      [`Uploaded to ISST0035861, but ${'x'.repeat(600)}`.slice(0, 499) + '…', WARNING],
    ],
    // Every record uploaded: the server's line lists them as the pill does, so nothing shows
    // under it, whether the records are joined with "and" or (older uploads) with commas.
    [
      {
        state: 'succeeded',
        records: [
          { number: 'ISST0000001', state: 'succeeded' },
          { number: 'ISST0000002', state: 'succeeded' },
        ],
        message: 'Uploaded to ISST0000001 and ISST0000002.',
      },
      'Uploaded to ISST0000001 and ISST0000002',
      'operations-pill is-connected',
      null,
    ],
    [
      {
        state: 'succeeded',
        records: [
          { number: 'AVIT0000001', state: 'succeeded' },
          { number: 'AVIT0000002', state: 'succeeded' },
          { number: 'AVIT0000003', state: 'succeeded' },
        ],
        message: 'Uploaded to AVIT0000001, AVIT0000002, AVIT0000003.',
      },
      'Uploaded to AVIT0000001, AVIT0000002 and AVIT0000003',
      'operations-pill is-connected',
      null,
    ],
    // One record of three warns: the whole line shows, as a warning.
    [
      {
        state: 'succeeded',
        records: [
          { number: 'ISST0000003', state: 'succeeded' },
          { number: 'ISST0000004', state: 'succeeded' },
          {
            number: 'ISST0000005',
            state: 'succeeded',
            warning: 'the summary could not be attached.',
          },
        ],
        message:
          'Uploaded to ISST0000003 and ISST0000004. Uploaded to ISST0000005, but the summary could not be attached.',
      },
      'Uploaded to ISST0000003, ISST0000004 and ISST0000005',
      'operations-pill is-connected',
      [
        'Uploaded to ISST0000003 and ISST0000004. Uploaded to ISST0000005, but the summary could not be attached.',
        WARNING,
      ],
    ],
    // A message that says more than the pill with nothing that failed is a note, not a warning.
    [
      {
        state: 'succeeded',
        records: [{ number: 'ISST0000006', state: 'succeeded' }],
        message: 'Uploaded to ISST0000006 after one retry.',
      },
      'Uploaded to ISST0000006',
      'operations-pill is-connected',
      ['Uploaded to ISST0000006 after one retry.', NOTE],
    ],
    // The server's lines while uploading: waiting says more than the pill, uploading does not.
    [
      {
        state: 'pending',
        records: [{ number: 'ISST0000007', state: 'pending' }],
        message: 'Waiting to upload the report to ISST0000007.',
      },
      'Uploading to ISST0000007…',
      'operations-pill is-running',
      ['Waiting to upload the report to ISST0000007.', NOTE],
    ],
    [
      {
        state: 'uploading',
        records: [
          { number: 'ISST0000008', state: 'succeeded' },
          { number: 'ISST0000009', state: 'uploading' },
        ],
        message: 'Uploading the report to ISST0000008 and ISST0000009.',
      },
      'Uploading to ISST0000008 and ISST0000009…',
      'operations-pill is-running',
      null,
    ],
  ];

  it(
    'Scenario: Given each upload of UPLOADS, when the library renders it, then the card shows ' +
      'exactly that pill and the line under it (the failure, or a message that says more than ' +
      'the pill, at most 500 characters), and no pill when nothing was to upload',
    async () => {
      const reports = UPLOADS.map(([upload], index) =>
        libraryReport({ id: `u${index}`, title: `Upload ${index}`, upload }),
      );
      const f = await bootFindings({ reports });
      const cards = f.node('report-list').children;
      UPLOADS.forEach(([, text, className, line], index) => {
        const pills = descendants(cards[index], item =>
          String(item.className).startsWith('operations-pill'),
        );
        assert.deepEqual(
          pills.map(pill => [pill.textContent, pill.className]),
          text ? [[text, className]] : [],
          `upload ${index}`,
        );
        const lines = descendants(cards[index], item =>
          String(item.className).startsWith('library-upload-message'),
        );
        assert.deepEqual(
          lines.map(item => [item.textContent, item.className]),
          line ? [line] : [],
          `upload ${index}`,
        );
      });
    },
  );

  it(
    'Scenario: Given uploads the server tracked to two records and the library keeps, when ' +
      'both records got the report, then only the pill shows; when the second record’s summary ' +
      'failed after its report was attached, then the server’s line shows under it as a warning',
    async () => {
      const { trackUpload } = require('../lib/scan-import/record-upload.cjs');
      const model = require('../lib/data/library-model.cjs');
      const numbers = ['ISST0000011', 'ISST0000012'];
      const tracked = failure => {
        const job = {};
        const tracker = trackUpload(job, (target, patch) => Object.assign(target, patch), {
          trigger: 'auto',
          numbers,
        });
        for (const number of numbers) {
          tracker.uploading(number);
          if (failure && number === numbers[1]) tracker.failed(number, failure);
          else
            tracker.succeeded(number, {
              url: `https://contoso.service-now.example/${number}`,
              detail: 'Attached threatlint-report.md',
            });
        }
        tracker.finish();
        return model.normalizeUpload({ ...job.upload, target: 'servicenow' });
      };
      const summaryRefused = Object.assign(
        new Error(
          'The report was attached to ISST0000012, but ServiceNow refused the summary attachment (HTTP 403). Ask your ServiceNow administrator for attachment rights.',
        ),
        {
          step: 'upload-summary',
          upstreamStatus: 403,
          record: 'ISST0000012',
          attached: [{ name: 'threatlint-report.md' }],
        },
      );
      const f = await bootFindings({
        reports: [
          libraryReport({ id: 'full', upload: tracked(null) }),
          libraryReport({ id: 'partial', upload: tracked(summaryRefused) }),
        ],
      });
      const shown = card =>
        descendants(card, item =>
          /^(?:operations-pill|library-upload-message)/.test(String(item.className)),
        ).map(item => [item.className, item.textContent]);
      const [full, partial] = f.node('report-list').children;
      assert.deepEqual(shown(full), [
        ['operations-pill is-connected', 'Uploaded to ISST0000011 and ISST0000012'],
      ]);
      assert.deepEqual(shown(partial), [
        ['operations-pill is-connected', 'Uploaded to ISST0000011 and ISST0000012'],
        [
          'library-upload-message is-warning',
          'Uploaded to ISST0000011. Uploaded to ISST0000012, but ServiceNow refused the summary attachment (HTTP 403). Ask your ServiceNow administrator for attachment rights.',
        ],
      ]);
    },
  );

  it(
    'Scenario: Given uploads the server tracked to 40 records with ServiceNow’s record links, ' +
      'whose line is cut off at 500 characters, when every record got the report, then only ' +
      'the pill shows; when the first or the last record’s summary failed after its report was ' +
      'attached, then that record’s warning shows under it',
    async () => {
      const { trackUpload } = require('../lib/scan-import/record-upload.cjs');
      const model = require('../lib/data/library-model.cjs');
      const numbers = Array.from(
        { length: 40 },
        (_, index) => `ISST${String(index + 1).padStart(7, '0')}`,
      );
      const last = numbers.at(-1);
      // As servicenow-attachments links and describes a record: the links and messages of 40
      // records take more than the library keeps of an upload's text.
      const link = number =>
        `https://contoso.service-now.example/nav_to.do?uri=x_isst_record.do?sys_id=${number.toLowerCase().padEnd(32, '0')}`;
      const tracked = failing => {
        const job = {};
        const tracker = trackUpload(job, (target, patch) => Object.assign(target, patch), {
          trigger: 'auto',
          numbers,
        });
        for (const number of numbers) {
          tracker.uploading(number);
          if (number === failing)
            tracker.failed(
              number,
              Object.assign(
                new Error(
                  `The report was attached to ${number}, but ServiceNow refused the summary attachment (HTTP 403).`,
                ),
                {
                  step: 'upload-summary',
                  upstreamStatus: 403,
                  record: number,
                  url: link(number),
                  attached: [{ name: 'threatlint-report.pdf' }],
                },
              ),
            );
          else
            tracker.succeeded(number, {
              url: link(number),
              detail:
                'Replaced 1 earlier Threatlint report file. Attached threatlint-report.pdf and threatlint-summary.pdf. No ticket fields were changed.',
            });
        }
        tracker.finish();
        return model.normalizeUpload({ ...job.upload, target: 'servicenow' });
      };
      const full = tracked(null);
      const lastWarns = tracked(last);
      const firstWarns = tracked(numbers[0]);
      assert.ok(full.message.length > 500, 'the server’s line is longer than the card shows');
      assert.ok(
        full.records.some(record => !record.url),
        'the library keeps only the first records’ links and messages',
      );
      const f = await bootFindings({
        reports: [
          libraryReport({ id: 'full', upload: full }),
          libraryReport({ id: 'last', upload: lastWarns }),
          libraryReport({ id: 'first', upload: firstWarns }),
        ],
      });
      const shown = card =>
        descendants(card, item =>
          /^(?:operations-pill|library-upload-message)/.test(String(item.className)),
        ).map(item => [item.className, item.textContent]);
      const pill = `Uploaded to ${numbers.slice(0, -1).join(', ')} and ${last}`;
      const [fullCard, lastCard, firstCard] = f.node('report-list').children;
      assert.deepEqual(shown(fullCard), [['operations-pill is-connected', pill]]);
      for (const [card, upload, number] of [
        [lastCard, lastWarns, last],
        [firstCard, firstWarns, numbers[0]],
      ]) {
        const warning = upload.records.find(record => record.number === number).warning;
        assert.match(warning, /summary attachment \(HTTP 403\)/);
        assert.deepEqual(shown(card), [
          ['operations-pill is-connected', pill],
          ['library-upload-message is-warning', warning],
        ]);
      }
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

describe('Feature: asking about a report of another workspace opens that workspace first', () => {
  const SESSIONS = [
    SESSION,
    { id: 's2', repoPath: '/x/scan-imports', reportCount: 1, provenance: { kind: 'scan-import' } },
  ];
  const IMPORTED = libraryReport({
    id: 'r5',
    title: 'MobSF import',
    agentId: 'appsec-findings-reviewer',
    sourceKind: 'scan-import',
    sourceLabel: 'MobSF import',
    workspace: 'Scan imports',
    previewUrl: `/api/report/s2/appsec-findings-reviewer/${CREATED}/json`,
    sessionId: 's2',
  });
  const FINDING = {
    id: 'MOB-7',
    title: 'Cleartext traffic',
    severity: 'HIGH',
    disposition: 'TRUE POSITIVE',
    body: 'b',
  };

  /** Boots on the Findings page with payments-api open and opens the import's finding row. */
  async function openImported(options = {}) {
    const route = request =>
      request.url === IMPORTED.previewUrl ? reply(readerPayload(IMPORTED, [FINDING])) : undefined;
    const f = await bootShell({
      sessions: SESSIONS,
      lastSession: 's1',
      library: { reports: [IMPORTED], findings: [libraryFinding(IMPORTED, { id: 'MOB-7' })] },
      hash: '#reports',
      route,
      ...options,
    });
    if (options.running) {
      f.sockets[0].open();
      f.node('start-run').click();
      await f.flush();
    }
    buttonIn(f.node('findings-rows'), 'Unauthenticated refund endpoint').click();
    await f.flush();
    return f;
  }

  /** Records each threatlint:ask with the workspace shown when it arrived. */
  function recordAsks(f) {
    const asks = [];
    f.document.addEventListener('threatlint:ask', event =>
      asks.push({
        context: event.detail.context,
        workspace: f.node('workspace-label').textContent,
      }),
    );
    return asks;
  }

  for (const [control, choose, type] of [
    ['the reader’s Ask', f => f.node('report-ask').click(), 'report'],
    [
      'a finding’s Ask how to fix this',
      f => buttonIn(f.node('report-findings'), '✦ Ask how to fix this').click(),
      'finding',
    ],
  ]) {
    it(
      `Scenario: Given a scan-import report saved in another workspace, opened from the ` +
        `findings table, when ${control} is chosen, then its workspace opens first and the ` +
        'question is asked there',
      async () => {
        const f = await openImported();
        assert.equal(f.node('workspace-label').textContent, 'payments-api');
        assert.equal(f.node('report-ask').hidden, false);
        const asks = recordAsks(f);
        const since = f.requests.length;
        choose(f);
        await f.flush();
        assert.deepEqual(requested(f, '/api/session/s2', since).slice(0, 1), [
          'GET /api/session/s2',
        ]);
        assert.equal(asks.length, 1);
        assert.equal(asks[0].context.type, type);
        assert.equal(asks[0].context.reportId, 'r5');
        assert.equal(asks[0].workspace, 'scan-imports', 'asked once the workspace is open');
        assert.equal(f.node('report-dialog').open, false);
        assert.equal(f.replaced.at(-1), '#chat');
      },
    );
  }

  it(
    'Scenario: Given a running review, when Ask is chosen for a report of another workspace, ' +
      'then a toast says to wait, and no workspace opens and nothing is asked',
    async () => {
      const f = await openImported({
        running: true,
        preferences: { provider: 'claude-code', models: {} },
      });
      const asks = recordAsks(f);
      const since = f.requests.length;
      f.node('report-ask').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/session/', since), []);
      assert.deepEqual(asks, []);
      assert.equal(
        f.toast(),
        'Wait for the current review to finish: this report is in another workspace, and asking about it opens that workspace.',
      );
      assert.equal(f.node('report-dialog').open, true);
    },
  );

  it(
    'Scenario: Given false positives of reports from other workspaces, when Close FP & tune ' +
      'Semgrep opens for each, then the Semgrep project is the report’s own workspace (none ' +
      'when it is not listed), never the open one, and a project the reader typed stays',
    async () => {
      const fp = {
        id: 'FP-1',
        title: 'Noise',
        severity: 'LOW',
        disposition: 'FALSE POSITIVE',
        confidence: 'HIGH',
        body: '**Scanner origin**: semgrep\nOriginal finding: AVIT0000001; js.lang.rule-id; a.js:1',
      };
      const orders = { id: 's3', repoPath: '/repos/orders-api', reportCount: 1 };
      const payload = (id, sessionId) => ({
        ...readerPayload(
          libraryReport({ id, agentId: 'appsec-findings-reviewer', sessionId, previewUrl: '' }),
          [fp],
        ),
      });
      const route = request => {
        if (request.url === '/api/library/reports/in-orders') return reply(payload('a', 's3'));
        if (request.url === '/api/library/reports/unlisted') return reply(payload('b', 's9'));
        return undefined;
      };
      const f = await bootShell({ sessions: [SESSION, orders], lastSession: 's1', route });
      const closeFp = async reportId => {
        f.emit('threatlint:open-report', { reportId });
        await f.flush();
        buttonIn(f.node('report-findings'), 'Close FP & tune Semgrep…').click();
      };
      await closeFp('in-orders');
      assert.equal(f.node('fp-semgrep-repo').value, 'orders-api');
      await closeFp('unlisted');
      assert.equal(f.node('fp-semgrep-repo').value, '', 'no workspace, no suggestion');
      f.node('fp-semgrep-repo').value = 'checkout-semgrep';
      await closeFp('in-orders');
      assert.equal(f.node('fp-semgrep-repo').value, 'checkout-semgrep');
    },
  );
});

describe('Feature: Load more never shows a row twice or skips one when the library moved', () => {
  /**
   * A library answering pages of two rows from state.items (in the library's order): two rows
   * for a first page (limit 50) and three for a next page (limit 51, which starts at the last row
   * shown). state.onNext runs before a next page is answered, as a change meanwhile.
   */
  function pagedLibrary(path, key, state) {
    return request => {
      const url = new URL(request.url, 'http://workbench.invalid');
      if (url.pathname !== path) return undefined;
      const offset = Number(url.searchParams.get('offset'));
      const limit = Number(url.searchParams.get('limit'));
      if (limit === 51) state.onNext?.();
      return reply({
        [key]: state.items.slice(offset, offset + (limit === 51 ? 3 : 2)),
        total: state.items.length,
        offset,
        limit,
        ...(key === 'reports' ? { unpublished: [] } : {}),
      });
    };
  }
  const reportsNamed = (...ids) => ids.map(id => libraryReport({ id, title: `Report ${id}` }));
  const cardIds = f => f.node('report-list').children.map(card => card.dataset.reportId);

  it(
    'Scenario: Given a report published between two pages, when Load more is chosen, then the ' +
      'list starts again from the top without duplicates, the status says why, and the first ' +
      'card’s Read report takes the focus',
    async () => {
      const [r9, r3, r2, r1] = reportsNamed('r9', 'r3', 'r2', 'r1');
      const state = { items: [r3, r2, r1] };
      state.onNext = () => {
        state.items = [r9, r3, r2, r1];
      };
      const f = await bootFindings(
        { reports: state.items },
        { route: pagedLibrary('/api/library/reports', 'reports', state) },
      );
      assert.deepEqual(cardIds(f), ['r3', 'r2']);
      const since = f.requests.length;
      f.node('library-more').focus();
      f.node('library-more').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/reports', since), [
        `GET /api/library/reports?${NEXT_PAGE(2)}`,
        `GET /api/library/reports?${FIRST_PAGE}`,
      ]);
      const cards = f.node('report-list').children;
      assert.deepEqual(cardIds(f), ['r9', 'r3']);
      assert.equal(
        f.node('library-status').textContent,
        'The reports changed while more were loading, so the list starts again from the top. ' +
          'Showing 2 of 4 reports.',
      );
      assert.equal(f.document.activeElement, buttonsIn(cards[0], 'Read report ↗')[0]);
    },
  );

  it(
    'Scenario: Given a shown report deleted and an older one published between two pages, so ' +
      'the total stays the same, when Load more is chosen, then the list starts again from the ' +
      'top, and paging on shows every report once with none skipped',
    async () => {
      const [r5, r4, r3, r2, r0] = reportsNamed('r5', 'r4', 'r3', 'r2', 'r0');
      const state = { items: [r5, r4, r3, r2] };
      state.onNext = () => {
        state.items = [r4, r3, r2, r0];
        state.onNext = undefined;
      };
      const f = await bootFindings(
        { reports: state.items },
        { route: pagedLibrary('/api/library/reports', 'reports', state) },
      );
      assert.deepEqual(cardIds(f), ['r5', 'r4']);
      f.node('library-more').click();
      await f.flush();
      assert.deepEqual(cardIds(f), ['r4', 'r3'], 'r3 is not skipped');
      assert.equal(
        f.node('library-status').textContent,
        'The reports changed while more were loading, so the list starts again from the top. ' +
          'Showing 2 of 4 reports.',
      );
      f.node('library-more').click();
      await f.flush();
      assert.deepEqual(cardIds(f), ['r4', 'r3', 'r2', 'r0']);
      assert.equal(f.node('library-status').textContent, 'Showing 4 of 4 reports.');
      assert.equal(f.node('library-more').hidden, true);
    },
  );

  it(
    'Scenario: Given findings that moved between two pages while their total stayed the same, ' +
      'when Load more is chosen, then the table starts again from the top and no finding shows ' +
      'twice or never',
    async () => {
      const [a1, a2, a3, a4, a0] = ['A-1', 'A-2', 'A-3', 'A-4', 'A-0'].map(id =>
        libraryFinding(MINE, { id, title: id }),
      );
      const state = { items: [a1, a2, a3, a4] };
      state.onNext = () => {
        state.items = [a0, a1, a3, a4];
        state.onNext = undefined;
      };
      const f = await bootFindings(
        { reports: [MINE] },
        { route: pagedLibrary('/api/library/findings', 'findings', state) },
      );
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['A-1', 'A-2'],
      );
      f.node('findings-more').click();
      await f.flush();
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['A-0', 'A-1'],
      );
      f.node('findings-more').click();
      await f.flush();
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['A-0', 'A-1', 'A-3', 'A-4'],
      );
      assert.equal(f.node('findings-status').textContent, 'Showing 4 of 4 findings.');
    },
  );

  it(
    'Scenario: Given a report that repeats a finding id on another page, and two findings alike ' +
      'in every field, when Load more is chosen until the end, then every finding shows once in ' +
      'the library’s order and the table never starts over',
    async () => {
      const finding = (id, title, severity) => libraryFinding(MINE, { id, title, severity });
      // The library's order: severity, then id, then the finding's place in its report.
      const state = {
        items: [
          finding('FP-1', 'High one', 'HIGH'),
          finding('FP-2', 'High two', 'HIGH'),
          finding('FP-1', 'Low repeat of FP-1', 'LOW'),
          finding('FP-3', 'Low three', 'LOW'),
          finding('FP-3', 'Low three', 'LOW'),
          finding('FP-4', 'Low four', 'LOW'),
        ],
      };
      const f = await bootFindings(
        { reports: [MINE] },
        { route: pagedLibrary('/api/library/findings', 'findings', state) },
      );
      const since = f.requests.length;
      // A table that starts over keeps offering Load more, so the clicks are bounded.
      for (let click = 0; click < 4 && !f.node('findings-more').hidden; click += 1) {
        f.node('findings-more').click();
        await f.flush();
      }
      assert.equal(f.node('findings-more').hidden, true, 'the last page was reached');
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${NEXT_PAGE(2)}`,
        `GET /api/library/findings?${NEXT_PAGE(4)}`,
      ]);
      assert.deepEqual(
        rowTexts(f).map(row => `${row[0]} ${row[1]}`),
        state.items.map(item => `${item.id} ${item.title}${item.location}`),
      );
      assert.equal(f.node('findings-status').textContent, 'Showing 6 of 6 findings.');
    },
  );

  it(
    'Scenario: Given the last finding shown was triaged between two pages, when Load more is ' +
      'chosen, then the next page follows it without starting over',
    async () => {
      const [a1, a2, a3] = ['A-1', 'A-2', 'A-3'].map(id =>
        libraryFinding(MINE, { id, title: `Finding ${id}` }),
      );
      const state = { items: [a1, a2, a3] };
      state.onNext = () => {
        state.items = [a1, { ...a2, disposition: 'FALSE POSITIVE', confidence: 'LIKELY' }, a3];
      };
      const f = await bootFindings(
        { reports: [MINE] },
        { route: pagedLibrary('/api/library/findings', 'findings', state) },
      );
      const since = f.requests.length;
      f.node('findings-more').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${NEXT_PAGE(2)}`,
      ]);
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['A-1', 'A-2', 'A-3'],
      );
      assert.equal(f.node('findings-status').textContent, 'Showing 3 of 3 findings.');
    },
  );

  it(
    'Scenario: Given a list a change elsewhere marked as having news, when Load more appends ' +
      'the next page, then the news and Refresh stay until the list loads from the top again',
    async () => {
      const uploading = {
        state: 'uploading',
        records: [{ number: 'ISST0000001', state: 'uploading' }],
        message: '',
      };
      const done = {
        state: 'succeeded',
        records: [{ number: 'ISST0000001', state: 'succeeded' }],
        message: 'Uploaded to ISST0000001.',
      };
      const [a, b, c] = ['a', 'b', 'c'].map((id, index) =>
        libraryReport({ id, title: `R ${id}`, createdAt: CREATED - index }),
      );
      const state = { items: [{ ...a, upload: uploading }, b, c] };
      const f = await bootFindings(
        { reports: state.items },
        { route: pagedLibrary('/api/library/reports', 'reports', state) },
      );
      buttonsIn(f.node('report-list').children[1], 'Read report ↗')[0].focus();
      state.items = [{ ...a, upload: done }, b, c];
      f.emit('threatlint:scanimport-job', { id: 'j', status: 'done', reportId: 'a' });
      await f.flush();
      const news = 'Showing 2 of 3 reports. New or updated reports are available.';
      assert.equal(f.node('library-status').textContent, news);
      assert.equal(f.node('library-refresh').hidden, false);
      f.node('library-more').click();
      await f.flush();
      assert.deepEqual(cardIds(f), ['a', 'b', 'c']);
      assert.equal(
        f.node('library-status').textContent,
        'Showing 3 of 3 reports. New or updated reports are available.',
      );
      assert.equal(f.node('library-refresh').hidden, false);
      assert.match(f.node('report-list').children[0].textContent, /Uploading to ISST0000001…/);
      f.node('library-refresh').click();
      await f.flush();
      assert.match(f.node('report-list').children[0].textContent, /Uploaded to ISST0000001/);
      assert.equal(f.node('library-status').textContent, 'Showing 2 of 3 reports.');
      assert.equal(f.node('library-refresh').hidden, true);
    },
  );
});

describe('Feature: a change elsewhere keeps the reader’s pages and focus on the Findings page', () => {
  const findings = ['A-1', 'A-2', 'A-3', 'A-4'].map(id =>
    libraryFinding(MINE, { id, title: `Finding ${id}` }),
  );

  /** Findings in pages of two (A-1..A-3, total 3) until `changed`, then A-4 joins the top. */
  function pagedRoute(state) {
    return request => {
      if (request.url === '/api/library/facets')
        return reply({ reports: 1, findings: state.changed ? 4 : 3, mine: {} });
      if (request.url === `/api/library/findings?${FIRST_PAGE}`)
        return reply(
          state.changed
            ? { findings: [findings[3], findings[0]], total: 4, offset: 0, limit: 50 }
            : { findings: findings.slice(0, 2), total: 3, offset: 0, limit: 50 },
        );
      if (request.url === `/api/library/findings?${NEXT_PAGE(2)}`)
        return reply({ findings: findings.slice(1, 3), total: 3, offset: 1, limit: 51 });
      return undefined;
    };
  }

  it(
    'Scenario: Given findings paged with Load more and a focused row, when a scan import ' +
      'finishes elsewhere, then the rows and the focus stay, the status says new findings are ' +
      'available, and Refresh findings reloads the first page with the heading focused',
    async () => {
      const state = { changed: false };
      const f = await bootFindings({ reports: [MINE] }, { route: pagedRoute(state) });
      f.node('findings-more').click();
      await f.flush();
      const rows = f.node('findings-rows').children;
      const focused = f.document.activeElement;
      assert.equal(focused, buttonsIn(rows[2], 'Finding A-3')[0]);
      state.changed = true;
      f.emit('threatlint:scanimport-job', { id: 'j', status: 'done', reportId: 'other' });
      await f.flush();
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['A-1', 'A-2', 'A-3'],
      );
      assert.equal(f.node('findings-rows').children[2], rows[2], 'the same row elements');
      assert.equal(f.document.activeElement, focused);
      assert.equal(
        f.node('findings-status').textContent,
        'Showing 3 of 3 findings. New or updated findings are available.',
      );
      assert.equal(f.node('findings-refresh').hidden, false);
      assert.equal(f.node('report-nav-count').textContent, '4', 'the counts still refresh');
      const since = f.requests.length;
      f.node('findings-refresh').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${FIRST_PAGE}`,
      ]);
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['A-4', 'A-1'],
      );
      assert.equal(f.node('findings-refresh').hidden, true);
      assert.equal(f.node('findings-status').textContent, 'Showing 2 of 4 findings.');
      assert.equal(f.document.activeElement, f.node('findings-heading'));
    },
  );

  it(
    'Scenario: Given Load more on its way, when a scan import finishes elsewhere before it ' +
      'answers, then the change is checked once the page is shown: the rows and focus stay, and ' +
      'the status offers Refresh',
    async () => {
      const state = { changed: false };
      const held = deferred();
      const paged = pagedRoute(state);
      const route = request =>
        request.url === `/api/library/findings?${NEXT_PAGE(2)}`
          ? held.promise.then(() => paged(request))
          : paged(request);
      const f = await bootFindings({ reports: [MINE] }, { route });
      f.node('findings-more').focus();
      f.node('findings-more').click();
      await f.flush();
      assert.equal(f.node('findings-more').textContent, 'Loading…');
      state.changed = true;
      const since = f.requests.length;
      f.emit('threatlint:scanimport-job', { id: 'j', status: 'done', reportId: 'other' });
      await f.flush();
      assert.deepEqual(
        requested(f, '/api/library/findings', since),
        [],
        'no check while the page is on its way',
      );
      held.resolve();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?${FIRST_PAGE}`,
      ]);
      const rows = f.node('findings-rows').children;
      assert.deepEqual(
        rowTexts(f).map(row => row[0]),
        ['A-1', 'A-2', 'A-3'],
      );
      assert.equal(f.document.activeElement, buttonsIn(rows[2], 'Finding A-3')[0]);
      assert.equal(
        f.node('findings-status').textContent,
        'Showing 3 of 3 findings. New or updated findings are available.',
      );
      assert.equal(f.node('findings-refresh').hidden, false);
    },
  );

  it(
    'Scenario: Given one page shown with no focus in it, when a review finishes and the ' +
      'library answers a changed upload, then the card shows it at once with no Refresh offered',
    async () => {
      let upload = { state: 'uploading', records: [{ number: 'ISST0035859', state: 'uploading' }] };
      const route = request =>
        request.url === `/api/library/reports?${FIRST_PAGE}`
          ? reply({
              reports: [libraryReport({ upload })],
              total: 1,
              offset: 0,
              limit: 50,
              unpublished: [],
            })
          : undefined;
      const f = await bootFindings({ reports: [MINE] }, { route });
      assert.match(f.node('report-list').textContent, /Uploading to ISST0035859…/);
      upload = { state: 'succeeded', records: [{ number: 'ISST0035859', state: 'succeeded' }] };
      f.emit('threatlint:scanimport-job', { id: 'j', status: 'done', reportId: 'r1' });
      await f.flush();
      assert.match(f.node('report-list').textContent, /Uploaded to ISST0035859/);
      assert.equal(f.node('library-refresh').hidden, true);
      assert.equal(f.node('library-status').textContent, 'Showing 1 of 1 report.');
    },
  );

  it(
    'Scenario: Given a list the library answers unchanged, when a review finishes, then its ' +
      'rows are left exactly as they were',
    async () => {
      const f = await bootFindings({ reports: [MINE], findings: [libraryFinding(MINE)] });
      const [row] = f.node('findings-rows').children;
      const [card] = f.node('report-list').children;
      f.emit('threatlint:scanimport-job', { id: 'j', status: 'done', reportId: 'r1' });
      await f.flush();
      assert.equal(f.node('findings-rows').children[0], row);
      assert.equal(f.node('report-list').children[0], card);
      assert.equal(f.node('findings-refresh').hidden, true);
    },
  );
});

describe('Feature: a control that goes when pressed hands the focus on', () => {
  it(
    'Scenario: Given the last page of the Report library, when Load more reports is chosen, ' +
      'then the button goes and the first new card’s Read report takes the focus',
    async () => {
      const reports = ['a', 'b', 'c'].map((id, index) =>
        libraryReport({ id, title: `R ${id}`, createdAt: CREATED - index }),
      );
      const route = request => {
        if (request.url === `/api/library/reports?${FIRST_PAGE}`)
          return reply({ reports: reports.slice(0, 2), total: 3, offset: 0, limit: 50 });
        if (request.url === `/api/library/reports?${NEXT_PAGE(2)}`)
          return reply({ reports: reports.slice(1), total: 3, offset: 1, limit: 51 });
        return undefined;
      };
      const f = await bootFindings({ reports }, { route });
      f.node('library-more').focus();
      f.node('library-more').click();
      await f.flush();
      assert.equal(f.node('library-more').hidden, true);
      const third = f.node('report-list').children[2];
      assert.equal(f.document.activeElement, buttonsIn(third, 'Read report ↗')[0]);
      assert.equal(
        f.document.activeElement.getAttribute('aria-label'),
        'Read report: R c',
        'named after its report',
      );
    },
  );

  it(
    'Scenario: Given the table narrowed to one report, when Show findings from every report is ' +
      'chosen, then its line goes and the search box takes the focus',
    async () => {
      const f = await bootFindings({ reports: [MINE], findings: [libraryFinding(MINE)] });
      buttonIn(f.node('report-list'), 'View findings').click();
      await f.flush();
      assert.equal(f.node('findings-report-scope').hidden, false);
      f.node('findings-report-clear').focus();
      f.node('findings-report-clear').click();
      await f.flush();
      assert.equal(f.node('findings-report-scope').hidden, true);
      assert.equal(f.document.activeElement, f.node('findings-search'));
    },
  );

  it(
    'Scenario: Given no row matches the filters of either list, when Clear filters is chosen, ' +
      'then the empty state goes and that list’s search box takes the focus',
    async () => {
      const f = await bootFindings({ reports: [] });
      f.node('findings-severity').value = 'CRITICAL';
      f.node('findings-severity').dispatchEvent(new Event('change'));
      f.node('library-source').value = 'scanner-review';
      f.node('library-source').dispatchEvent(new Event('change'));
      await f.flush();
      const clearFindings = buttonIn(f.node('findings-empty'), 'Clear filters');
      clearFindings.focus();
      clearFindings.click();
      await f.flush();
      assert.equal(f.document.activeElement, f.node('findings-search'));
      const clearReports = buttonIn(f.node('report-list'), 'Clear filters');
      clearReports.focus();
      clearReports.click();
      await f.flush();
      assert.equal(f.document.activeElement, f.node('library-search'));
    },
  );

  it(
    'Scenario: Given both lists failed to load, when Try again is chosen in each, then the ' +
      'empty state goes and that section’s heading, focusable from script only, takes the focus',
    async () => {
      let fail = true;
      const route = request =>
        fail && /^\/api\/library\/(findings|reports)\?/.test(request.url)
          ? reply({ error: 'The report library database is unavailable.' }, { status: 503 })
          : undefined;
      const f = await bootFindings({ reports: [MINE] }, { route });
      fail = false;
      for (const [container, heading] of [
        ['findings-empty', 'findings-heading'],
        ['report-list', 'library-heading'],
      ]) {
        const retry = buttonIn(f.node(container), 'Try again');
        retry.focus();
        retry.click();
        await f.flush();
        assert.equal(f.document.activeElement, f.node(heading), heading);
        assert.match(INDEX_HTML, new RegExp(`<h2 id="${heading}" tabindex="-1">`), heading);
      }
    },
  );

  it(
    'Scenario: Given three reports, when the middle one and then the last one are deleted and ' +
      'then the only one left, then the next card’s Read report, else the one before, else ' +
      'the library heading takes the focus',
    async () => {
      let reports = ['a', 'b', 'c'].map((id, index) =>
        libraryReport({ id, title: `R ${id}`, createdAt: CREATED - index }),
      );
      const route = request => {
        const removed = /^\/api\/library\/reports\/([^/?]+)$/.exec(request.url);
        if (request.method === 'DELETE' && removed) {
          reports = reports.filter(item => item.id !== removed[1]);
          return reply({ ok: true });
        }
        if (request.url === `/api/library/reports?${FIRST_PAGE}`)
          return reply({ reports, total: reports.length, offset: 0, limit: 50, unpublished: [] });
        return undefined;
      };
      const f = await bootFindings({ reports }, { route, confirm: true });
      const card = id => f.node('report-list').children.find(item => item.dataset.reportId === id);
      for (const [remove, focus] of [
        ['b', 'c'],
        ['c', 'a'],
        ['a', null],
      ]) {
        const control = buttonIn(card(remove), 'Delete…');
        control.focus();
        control.click();
        await f.flush();
        assert.equal(
          f.document.activeElement,
          focus ? buttonsIn(card(focus), 'Read report ↗')[0] : f.node('library-heading'),
          `after deleting ${remove}`,
        );
      }
    },
  );
});

describe('Feature: the viewer’s own reports the shared library did not take are named', () => {
  const REFUSED = [
    { id: 'r7', title: 'Monorepo code review', reason: 'It has more than 5,000 findings.' },
    { id: 'r8', title: '', reason: '' },
  ];

  it(
    'Scenario: Given web mode and refused reports, when the library loads, then one plain line ' +
      'names each report and its reason',
    async () => {
      const f = await bootFindings({ reports: [MINE], unpublished: REFUSED }, { profile: WEB });
      const notice = f.node('library-unpublished');
      assert.equal(notice.hidden, false);
      assert.deepEqual(
        notice.children.map(item => [item.localName, item.textContent]),
        [
          [
            'li',
            'Not in the shared library: Monorepo code review — It has more than 5,000 findings.',
          ],
          [
            'li',
            'Not in the shared library: Untitled report — The library gave no reason. Ask your administrator.',
          ],
        ],
      );
      // The list's accessible name names both kinds of line (not published, not updated).
      const label = /id="library-unpublished"\s+aria-label="([^"]*)"/.exec(INDEX_HTML)?.[1];
      assert.equal(
        label,
        'Your reports the shared library has not published or updated',
        'library-unpublished aria-label',
      );
    },
  );

  it(
    'Scenario: Given web mode and a new version of a listed report that the library refused or ' +
      'could not copy yet, when the library loads, then its line says it was not updated',
    async () => {
      const refused = [
        {
          id: 'r1',
          title: 'Payments threat model',
          reason:
            'Not updated: its 4 findings would take your reports past the 3 findings one member may keep.',
        },
        {
          id: 'r9',
          title: 'Checkout review',
          reason:
            'Not updated yet: your profile did not answer within 30 s. The library tries again later.',
        },
      ];
      const f = await bootFindings({ reports: [MINE], unpublished: refused }, { profile: WEB });
      assert.deepEqual(
        f.node('library-unpublished').children.map(item => item.textContent),
        [
          'Not updated in the shared library: Payments threat model — Its 4 findings would take your reports past the 3 findings one member may keep.',
          'Not updated in the shared library yet: Checkout review — Your profile did not answer within 30 s. The library tries again later.',
        ],
      );
    },
  );

  it(
    'Scenario: Given an oversized notice, when it is shown, then at most 20 entries show, each ' +
      'title cut to 200 and each reason to 300 characters, as text',
    async () => {
      const many = Array.from({ length: 25 }, (_, index) => ({
        id: `r${index}`,
        title: `<b>${'T'.repeat(300)}`,
        reason: 'R'.repeat(400),
      }));
      const f = await bootFindings({ reports: [MINE], unpublished: many }, { profile: WEB });
      const items = f.node('library-unpublished').children;
      assert.equal(items.length, 20);
      const title = `<b>${'T'.repeat(196)}…`;
      assert.equal(
        items[0].textContent,
        `Not in the shared library: ${title} — ${'R'.repeat(299)}…`,
      );
      assert.deepEqual(items[0].children, [], 'plain text, no markup');
    },
  );

  it(
    'Scenario: Given the desktop, or an answer with no list, when the library loads, then no ' +
      'notice shows and the section looks as before',
    async () => {
      for (const [unpublished, options] of [
        [[], { profile: WEB }],
        [REFUSED, {}],
        ['not a list', { profile: WEB }],
      ]) {
        const f = await bootFindings({ reports: [MINE], unpublished }, options);
        assert.equal(f.node('library-unpublished').hidden, true);
        assert.deepEqual(f.node('library-unpublished').children, []);
      }
    },
  );
});

describe('Feature: the browser smokes find the library’s Read report by the name it has', () => {
  it(
    'Scenario: Given every Read report locator of the browser smokes, when matched against a ' +
      'library card’s accessible name as Playwright matches a role name, then each finds it',
    async () => {
      const f = await bootFindings({ reports: [MINE] });
      const [read] = buttonsIn(f.node('report-list'), 'Read report ↗');
      // The card names its button after its report, so the visible "↗" is not in the name.
      const name = read.getAttribute('aria-label');
      assert.equal(name, 'Read report: Payments threat model');
      const locators = [];
      for (const file of fs.readdirSync(__dirname).filter(item => item.endsWith('smoke.cjs'))) {
        const source = fs.readFileSync(path.join(__dirname, file), 'utf8');
        const calls = source.matchAll(
          /getByRole\(\s*'button',\s*\{\s*name:\s*(?:'([^']*)'|\/((?:[^/\\\n]|\\.)+)\/([a-z]*))/g,
        );
        for (const [, literal, pattern, flags] of calls)
          if (/Read report/.test(literal ?? pattern))
            locators.push({ file, literal, pattern, flags });
      }
      assert.ok(locators.length >= 1, 'the main smoke reads a report from the library');
      for (const { file, literal, pattern, flags } of locators) {
        // A string matches a case-insensitive substring of the name, a pattern is tested as is.
        const found =
          literal === undefined
            ? new RegExp(pattern, flags).test(name)
            : name.toLowerCase().includes(literal.replace(/\s+/g, ' ').trim().toLowerCase());
        assert.ok(found, `${file}: ${literal ?? `/${pattern}/`} finds "${name}"`);
      }
    },
  );
});

describe('Feature: a desktop signed in to a team library shows the library as shared', () => {
  // A desktop Workbench signed in to a team library (web-profile.js): not the web portal, but
  // shared. beforeShell turns the fixture's web profile into that one before the shell loads.
  const MEMBER = {
    profile: { id: 'u1' },
    beforeShell: window => {
      Object.assign(window.ThreatlintProfile, {
        web: false,
        shared: true,
        user: { id: 'u1', name: 'Alice', email: 'alice@example.com' },
      });
    },
  };
  const OWN = libraryReport({ owner: { id: 'u1', name: 'Alice' } });
  const TEAM = { ...THEIRS, owner: { id: 'u2', name: 'Bob' } };
  // The viewer's own report saved by their Workbench on another computer: read from the library.
  const ELSEWHERE = libraryReport({
    id: 'r3',
    title: 'Laptop threat model',
    owner: { id: 'u1', name: 'Alice' },
    previewUrl: '/api/library/reports/r3',
    sessionId: null,
  });

  it(
    'Scenario: Given a signed-in member, when the Findings page opens, then the Owner column, ' +
      'Only mine, Yours and the team scope sentence appear as in web mode',
    async () => {
      const f = await bootFindings(
        {
          reports: [OWN, TEAM],
          findings: [libraryFinding(OWN), libraryFinding(TEAM, { id: 'MOB-1' })],
          facets: { reports: 2, findings: 2, mine: { reports: 1, findings: 1 } },
        },
        MEMBER,
      );
      assert.equal(f.node('findings-owner-heading').hidden, false);
      assert.equal(f.node('findings-mine-filter').hidden, false);
      assert.equal(f.node('library-mine-filter').hidden, false);
      const owners = f.node('findings-rows').children.map(row => row.children[7].textContent);
      assert.deepEqual(owners, ['AliceYours', 'Bob']);
      assert.equal(
        f.node('reports-workspace').textContent,
        '2 findings in 2 reports shared with every member of your team’s library · yours: 1 ' +
          'finding in 1 report.',
      );
      const since = f.requests.length;
      f.node('library-mine').checked = true;
      f.node('library-mine').dispatchEvent(new Event('change'));
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/reports', since), [
        `GET /api/library/reports?mine=1&${FIRST_PAGE}`,
      ]);
    },
  );

  it(
    'Scenario: Given a signed-in member, when On this computer is ticked, then both lists ask for ' +
      'what is saved here, without Only mine, name no owner, offer no Delete, and keep it for View findings',
    async () => {
      const here = { ...OWN, owner: null, mine: null, here: true };
      const f = await bootFindings({ reports: [here], findings: [libraryFinding(here)] }, MEMBER);
      const tick = async id => {
        const since = f.requests.length;
        f.node(id).checked = true;
        f.node(id).dispatchEvent(new Event('change'));
        await f.flush();
        return requested(f, '/api/library/', since);
      };
      for (const [list, route] of [
        ['library', 'reports'],
        ['findings', 'findings'],
      ]) {
        assert.equal(f.node(`${list}-here-filter`).hidden, false);
        await tick(`${list}-mine`);
        assert.deepEqual(await tick(`${list}-here`), [
          `GET /api/library/${route}?here=1&${FIRST_PAGE}`,
        ]);
        assert.equal(f.node(`${list}-mine`).disabled, true);
      }
      const [row] = f.node('report-list').children;
      assert.match(row.textContent, /On this computer/);
      assert.doesNotMatch(row.textContent, /Unknown owner|Yours/);
      assert.equal(buttonsIn(row, 'Delete…').length, 0);
      const since = f.requests.length;
      buttonIn(row, 'View findings').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/findings', since), [
        `GET /api/library/findings?report=${here.id}&here=1&${FIRST_PAGE}`,
      ]);
    },
  );

  for (const [what, options] of [
    ['nobody signed in', {}],
    ['the web portal', { profile: WEB }],
  ])
    it(`Scenario: Given ${what}, when the Findings page opens, then On this computer is not offered`, async () => {
      const f = await bootFindings({ reports: [MINE] }, options);
      assert.equal(f.node('library-here-filter').hidden, true);
      assert.equal(f.node('findings-here-filter').hidden, true);
    });

  it(
    'Scenario: Given the desktop goes on after its person signed in again, when the page hears of ' +
      'it, then the lists are read again',
    async () => {
      const f = await bootFindings({ reports: [OWN] }, MEMBER);
      const since = f.requests.length;
      f.document.dispatchEvent(new CustomEvent('threatlint:signed-in'));
      await f.flush();
      assert.equal(requested(f, '/api/library/reports', since).length, 1);
      assert.equal(requested(f, '/api/library/findings', since).length, 1);
    },
  );

  it(
    'Scenario: Given a signed-in member, when the library renders, then Delete shows only on ' +
      'their own reports, and its confirmation says every member loses access',
    async () => {
      const f = await bootFindings({ reports: [OWN, TEAM] }, { ...MEMBER, confirm: true });
      const [own, other] = f.node('report-list').children;
      assert.equal(buttonsIn(own, 'Delete…').length, 1);
      assert.equal(buttonsIn(other, 'Delete…').length, 0);
      buttonIn(own, 'Delete…').click();
      await f.flush();
      assert.equal(
        f.confirmations.at(-1),
        'Delete "Payments threat model" from the report library? Every member of your team’s ' +
          'library loses access to it. Downloaded copies and tracker attachments will remain.',
      );
    },
  );

  it(
    'Scenario: Given the member’s own report saved on another computer, when the library ' +
      'renders, then its card says so, offers downloads and no one page, and keeps Delete',
    async () => {
      const f = await bootFindings({ reports: [OWN, ELSEWHERE] }, MEMBER);
      const [here, elsewhere] = f.node('report-list').children;
      assert.doesNotMatch(here.textContent, /Saved from another computer/);
      assert.match(elsewhere.textContent, /AliceYoursSaved from another computer/);
      assert.equal(buttonsIn(elsewhere, 'Delete…').length, 1);
      assert.deepEqual(
        descendants(elsewhere, item => item.localName === 'a').map(link => link.textContent),
        ['↓ Markdown', '↓ PDF'],
      );
    },
  );

  it(
    'Scenario: Given the member’s own report saved on another computer, when it opens in the ' +
      'reader, then what needs the saved copy is hidden, the reader says why, and neither the ' +
      'open workspace nor its review overview is used',
    async () => {
      const finding = {
        id: 'TM-001',
        title: 'Unauthenticated refund endpoint',
        severity: 'HIGH',
        disposition: 'FALSE POSITIVE',
        body: '**Scanner origin**: semgrep',
      };
      const route = request =>
        request.url === ELSEWHERE.previewUrl
          ? reply(readerPayload({ ...ELSEWHERE, agentId: 'appsec-findings-reviewer' }, [finding]))
          : undefined;
      const f = await bootFindings({ reports: [ELSEWHERE] }, { ...MEMBER, route });
      const since = f.requests.length;
      buttonIn(f.node('report-list'), 'Read report ↗').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/', since), [`GET ${ELSEWHERE.previewUrl}`]);
      assert.equal(f.node('report-dialog').open, true);
      assert.equal(f.node('report-ask').hidden, true);
      assert.equal(f.node('report-attach-review').hidden, true);
      assert.equal(f.node('report-resolve-selected').hidden, true);
      assert.equal(f.node('download-onepager').classList.contains('hidden'), true);
      const card = f.node('report-findings').children[0];
      assert.deepEqual(
        descendants(card, item => ['button', 'a', 'input'].includes(item.localName)),
        [],
      );
      assert.match(
        f.node('report-quality').textContent,
        /Saved from another computer\. Asking, triage, tuning, tickets, ServiceNow attachments and one pagers run in the Workbench that saved it/,
      );
    },
  );

  // The member's own report the list still names a saved copy on this computer for, though the
  // copy is gone (deleted here since the list loaded, or deleted while signed out).
  const GONE = 'Report not found';
  const libraryUrl = id => `/api/library/reports/${encodeURIComponent(id)}`;
  const LIBRARY_COPY = { ...OWN, previewUrl: libraryUrl(OWN.id), sessionId: null };
  const goneHere = request => {
    if (request.url === OWN.previewUrl) return reply({ error: GONE }, { status: 404 });
    if (request.url === libraryUrl(OWN.id)) return reply(readerPayload(LIBRARY_COPY, []));
    return undefined;
  };

  it(
    'Scenario: Given the member’s own report whose saved copy on this computer is gone, when ' +
      'Read report is chosen, then the library’s copy opens, as one saved on another computer',
    async () => {
      const f = await bootFindings({ reports: [OWN] }, { ...MEMBER, route: goneHere });
      const since = f.requests.length;
      buttonIn(f.node('report-list'), 'Read report ↗').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/', since), [
        `GET ${OWN.previewUrl}`,
        `GET ${libraryUrl(OWN.id)}`,
      ]);
      assert.equal(f.node('report-dialog').open, true);
      assert.equal(f.toast(), '', 'no "Report not found"');
      assert.equal(f.node('report-ask').hidden, true);
      assert.match(f.node('report-quality').textContent, /Saved from another computer/);
    },
  );

  it(
    'Scenario: Given the member’s own report whose saved copy on this computer is gone, when ' +
      'one of its findings is chosen, then the library’s copy opens',
    async () => {
      const f = await bootFindings(
        { reports: [OWN], findings: [libraryFinding(OWN)] },
        { ...MEMBER, route: goneHere },
      );
      const since = f.requests.length;
      buttonIn(f.node('findings-rows'), 'Unauthenticated refund endpoint').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/report/', since), [`GET ${OWN.previewUrl}`]);
      assert.deepEqual(requested(f, '/api/library/reports/', since), [`GET ${libraryUrl(OWN.id)}`]);
      assert.equal(f.node('report-dialog').open, true);
    },
  );

  it(
    'Scenario: Given a saved copy that fails otherwise (not a 404), when Read report is chosen, ' +
      'then its error shows and the library is not asked',
    async () => {
      const route = request =>
        request.url === OWN.previewUrl
          ? reply({ error: 'The report could not be read.' }, { status: 500 })
          : undefined;
      const f = await bootFindings({ reports: [OWN] }, { ...MEMBER, route });
      const since = f.requests.length;
      buttonIn(f.node('report-list'), 'Read report ↗').click();
      await f.flush();
      assert.deepEqual(requested(f, '/api/', since), [`GET ${OWN.previewUrl}`]);
      assert.equal(f.toast(), 'The report could not be read.');
      assert.notEqual(f.node('report-dialog').open, true);
    },
  );

  it(
    'Scenario: Given the member’s own report saved on this computer, when it opens in the ' +
      'reader, then Ask is offered as on any desktop',
    async () => {
      const route = request =>
        request.url === OWN.previewUrl ? reply(readerPayload(OWN, [])) : undefined;
      const f = await bootFindings({ reports: [OWN] }, { ...MEMBER, route });
      buttonIn(f.node('report-list'), 'Read report ↗').click();
      await f.flush();
      assert.equal(f.node('report-ask').hidden, false);
      assert.doesNotMatch(f.node('report-quality').textContent, /another computer/);
    },
  );

  it(
    'Scenario: Given the team library could not be reached, when the library loads, then the ' +
      'answer’s notice shows beside the unpublished notice, as text',
    async () => {
      const notice =
        'The shared library could not be reached; showing reports saved on this computer.';
      const route = request =>
        request.url.startsWith('/api/library/reports?')
          ? reply({ reports: [OWN], total: 1, offset: 0, limit: 50, unpublished: [], notice })
          : undefined;
      const f = await bootFindings({ reports: [OWN] }, { ...MEMBER, route });
      assert.equal(f.node('library-notice').hidden, false);
      assert.equal(f.node('library-notice').textContent, notice);
      assert.deepEqual(f.node('library-notice').children, [], 'plain text, no markup');
      assert.match(INDEX_HTML, /id="library-notice" role="status"/);
    },
  );

  it(
    'Scenario: Given a member and refused reports, when the library loads, then the ' +
      'unpublished notice names them as in web mode',
    async () => {
      const f = await bootFindings(
        {
          reports: [OWN],
          unpublished: [{ id: 'r7', title: 'Monorepo review', reason: 'It is too large.' }],
        },
        MEMBER,
      );
      assert.equal(f.node('library-unpublished').hidden, false);
      assert.deepEqual(
        f.node('library-unpublished').children.map(item => item.textContent),
        ['Not in the shared library: Monorepo review — It is too large.'],
      );
    },
  );

  it(
    'Scenario: Given the desktop not signed in, when an answer carries a notice, then neither ' +
      'notice shows and nothing reads as shared',
    async () => {
      const route = request =>
        request.url.startsWith('/api/library/reports?')
          ? reply({ reports: [MINE], total: 1, offset: 0, limit: 50, unpublished: [], notice: 'x' })
          : undefined;
      const f = await bootFindings({ reports: [MINE] }, { route });
      assert.equal(f.node('library-notice').hidden, true);
      assert.equal(f.node('library-notice').textContent, '');
      assert.equal(f.node('findings-owner-heading').hidden, true);
      assert.doesNotMatch(f.node('report-list').textContent, /another computer|Yours/);
    },
  );

  // What a desktop answers from this computer for a member the library signed out mid-session:
  // the member's own reports with no owner, and a notice saying why.
  const SIGNED_OUT =
    'You were signed out of the team library; showing reports saved on this computer. Sign in ' +
    'again in Settings › General › Team library.';

  it(
    'Scenario: Given a member the library signed out, when the Findings page lists the reports ' +
      'of this computer with no owner, then rows and cards name the member, never "Unknown ' +
      'owner", and both sections say why',
    async () => {
      const local = libraryReport({ owner: null, mine: true });
      const route = request => {
        if (request.url.startsWith('/api/library/findings?'))
          return reply({
            findings: [libraryFinding(local)],
            total: 1,
            offset: 0,
            limit: 50,
            notice: SIGNED_OUT,
          });
        if (request.url.startsWith('/api/library/reports?'))
          return reply({
            reports: [local],
            total: 1,
            offset: 0,
            limit: 50,
            unpublished: [],
            notice: SIGNED_OUT,
          });
        return undefined;
      };
      const f = await bootFindings({ reports: [local] }, { ...MEMBER, route });
      const owners = f.node('findings-rows').children.map(row => row.children[7].textContent);
      assert.deepEqual(owners, ['AliceYours']);
      assert.match(f.node('report-list').textContent, /AliceYours/);
      assert.doesNotMatch(
        `${f.node('findings-rows').textContent}${f.node('report-list').textContent}`,
        /Unknown owner/,
      );
      assert.equal(f.node('findings-notice').hidden, false);
      assert.equal(f.node('findings-notice').textContent, SIGNED_OUT);
      assert.equal(f.node('library-notice').textContent, SIGNED_OUT);
    },
  );

  it(
    'Scenario: Given a member’s own report with no owner and no name in the profile, when it ' +
      'is listed, then it reads "You", and another member’s report with no owner stays ' +
      '"Unknown owner"',
    async () => {
      const own = libraryReport({ owner: null, mine: true });
      const theirs = { ...THEIRS, owner: null };
      const f = await bootFindings(
        {
          reports: [own, theirs],
          findings: [libraryFinding(own), libraryFinding(theirs, { id: 'MOB-1' })],
        },
        {
          ...MEMBER,
          beforeShell: window => {
            MEMBER.beforeShell(window);
            window.ThreatlintProfile.user = { id: 'u1', name: '', email: 'alice@example.com' };
          },
        },
      );
      const owners = f.node('findings-rows').children.map(row => row.children[7].textContent);
      assert.deepEqual(owners, ['YouYours', 'Unknown owner']);
    },
  );

  it(
    'Scenario: Given a member, when only the findings reload (a filter changes) and the answer ' +
      'comes from this computer because the library could not be reached, then the Findings ' +
      'section says so, as text, and the notice goes with the next answer that has none',
    async () => {
      const offline =
        'The shared library could not be reached; showing reports saved on this computer.';
      let reachable = true;
      const route = request =>
        request.url.startsWith('/api/library/findings?')
          ? reply({
              findings: [libraryFinding(OWN)],
              total: 1,
              offset: 0,
              limit: 50,
              ...(reachable ? {} : { notice: offline }),
            })
          : undefined;
      const f = await bootFindings({ reports: [OWN] }, { ...MEMBER, route });
      assert.equal(f.node('findings-notice').hidden, true);
      reachable = false;
      const since = f.requests.length;
      f.node('findings-severity').value = 'HIGH';
      f.node('findings-severity').dispatchEvent(new Event('change'));
      await f.flush();
      assert.deepEqual(requested(f, '/api/library/reports', since), [], 'a findings-only reload');
      assert.equal(f.node('findings-notice').hidden, false);
      assert.equal(f.node('findings-notice').textContent, offline);
      assert.deepEqual(f.node('findings-notice').children, [], 'plain text, no markup');
      assert.equal(f.node('library-notice').hidden, true);
      assert.match(INDEX_HTML, /id="findings-notice" role="status"/);
      reachable = true;
      f.node('findings-severity').value = '';
      f.node('findings-severity').dispatchEvent(new Event('change'));
      await f.flush();
      assert.equal(f.node('findings-notice').hidden, true);
      assert.equal(f.node('findings-notice').textContent, '');
    },
  );

  it(
    'Scenario: Given the desktop not signed in, when the findings answer carries a notice, then ' +
      'it does not show',
    async () => {
      const route = request =>
        request.url.startsWith('/api/library/findings?')
          ? reply({ findings: [], total: 0, offset: 0, limit: 50, notice: 'x' })
          : undefined;
      const f = await bootFindings({ reports: [MINE] }, { route });
      assert.equal(f.node('findings-notice').hidden, true);
      assert.equal(f.node('findings-notice').textContent, '');
    },
  );

  it(
    'Scenario: Given a desktop with a team library it is not signed in to, when Delete is ' +
      'chosen, then the confirmation says a shared copy stays until it is deleted signed in',
    async () => {
      const f = await bootFindings(
        { reports: [MINE] },
        {
          // The desktop's web-profile.js: local, not shared, with the library's status it read.
          profile: { id: 'u1' },
          beforeShell: window => {
            Object.assign(window.ThreatlintProfile, {
              web: false,
              shared: false,
              sharedLibrary: { configured: true, state: 'signed_out' },
            });
          },
        },
      );
      buttonIn(f.node('report-list'), 'Delete…').click();
      await f.flush();
      assert.equal(
        f.confirmations.at(-1),
        'Delete "Payments threat model" from the report library? Downloaded copies and tracker ' +
          'attachments will remain. If you shared it with your team library, it stays there ' +
          'until you sign in and delete it in the Report library.',
      );
    },
  );

  it(
    'Scenario: Given a desktop with no team library configured, when Delete is chosen, then the ' +
      'confirmation says nothing of one',
    async () => {
      const f = await bootFindings(
        { reports: [MINE] },
        {
          profile: { id: 'u1' },
          beforeShell: window => {
            Object.assign(window.ThreatlintProfile, {
              web: false,
              shared: false,
              sharedLibrary: { configured: false, state: 'off' },
            });
          },
        },
      );
      buttonIn(f.node('report-list'), 'Delete…').click();
      await f.flush();
      assert.doesNotMatch(f.confirmations.at(-1), /team library/);
    },
  );
});
