'use strict';

/**
 * Feature: the scan-import page shows the ServiceNow upload of a finished import as the server
 * records it: Retry upload only when the server says a retry redoes a failure (upload.retryable) or
 * clears a warning (upload.completable), otherwise a hint that says how to post again (and a Post to
 * ServiceNow… dialog that opens on the record to post again, never a single AVIT of a mapping), a
 * report attached with a later step failed as Uploaded with its warning, and every outcome announced
 * through a live region that is already in the page.
 *
 * The real web/public/scan-import.js runs against the fake DOM (helpers/dom.cjs) with a recording
 * fetch; nothing reaches the network.
 */
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  idsFromIndexHtml,
  loadWithKernel,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');

const IDS = idsFromIndexHtml();
const RECORD = 'ISST0035859';
const OTHER = 'SCTASK0012345';
const RECORD_URL = 'https://snow.example.test/nav_to.do?uri=u_isst.do%3Fsys_id%3D0123456789';
const HINT = 'Fix the cause, then post again with Post to ServiceNow…';

/**
 * A scan-import page whose requests are answered from `table` (URL → reply or function). `profile`
 * is window.ThreatlintProfile ({ web: true } for the web portal; none on the desktop); `timers`
 * replaces the page's timer functions (by default no timer ever fires).
 */
function scanImportPage(table, { profile, timers: ownTimers = {} } = {}) {
  const document = createDocument({ ids: IDS });
  const requests = [];
  const fetch = async (url, init = {}) => {
    const request = { url, method: init.method, body: init.body && JSON.parse(init.body) };
    requests.push(request);
    const reply = table[url] ?? (url === '/api/sessions' ? response([]) : null);
    if (typeof reply === 'function') return reply(request);
    return reply || response([]);
  };
  const window = Object.assign(new EventTarget(), {
    ThreatlintPlatformControls: {
      batchControls: () => document.createElement('div'),
      batchOptions: () => ({}),
    },
    ...(profile ? { ThreatlintProfile: profile } : {}),
  });
  const timers = {
    setTimeout: () => 0,
    clearTimeout() {},
    setInterval: () => 0,
    clearInterval() {},
    ...ownTimers,
  };
  const context = loadWithKernel('poller-pager.js', {
    document,
    window,
    fetch,
    URL,
    CustomEvent: DetailEvent,
    Node: FakeElement,
    ...timers,
  });
  loadWithKernel('scan-import.js', context);
  return { document, requests, node: id => document.getElementById(id) };
}

const uploadOf = (state, records, extra = {}) => ({
  trigger: 'auto',
  state,
  records,
  message: '',
  attempts: 1,
  startedAt: 1,
  finishedAt: 2,
  retryable: false,
  completable: false,
  ...extra,
});
const doneJob = (upload, extra = {}) => ({
  id: 'job-1',
  source: 'mobsf',
  title: 'scan.pdf',
  status: 'done',
  reportId: 'rep-9',
  counts: { total: 12, tp: 10, fp: 2, unverified: 10 },
  reviewedCount: 12,
  upload,
  ...extra,
});

/**
 * A page following job-1, whose poll answers `job`; returns the shown upload. `routes` answers
 * other requests, and `options` is scanImportPage's.
 */
async function shown(job, history = [], routes = {}, options = {}) {
  const page = scanImportPage(
    {
      '/api/scan-import/job-1': response(job),
      '/api/scan-import': response(history),
      ...routes,
    },
    options,
  );
  await settle(4);
  page.document.dispatchEvent(
    new DetailEvent('threatlint:triage-accepted', {
      detail: { id: 'job-1', status: 'queued', source: 'mobsf', title: 'scan.pdf' },
    }),
  );
  await settle(8);
  const node = page.node;
  return {
    page,
    pill: node('scanimport-upload-state').textContent,
    tone: node('scanimport-upload-state').className,
    message: node('scanimport-upload-message').textContent,
    live: node('scanimport-upload-live').textContent,
    retry: !node('scanimport-upload-retry').hidden,
    hint: node('scanimport-upload-hint').hidden ? null : node('scanimport-upload-hint').textContent,
    links: node('scanimport-upload-records').children.map(link => link.getAttribute('href')),
  };
}

describe('Feature: Retry upload is offered only when the server says it redoes the failure', () => {
  it('Scenario: Given an automatic upload to the import’s record that failed and is retryable, when it is shown, then Retry upload is offered and no other hint', async () => {
    const view = await shown(
      doneJob(
        uploadOf('failed', [{ number: RECORD, state: 'failed', message: 'Refused.' }], {
          message: `Not uploaded to ${RECORD}: Refused.`,
          retryable: true,
        }),
        { number: RECORD },
      ),
    );
    assert.deepEqual([view.pill, view.retry, view.hint], ['NOT UPLOADED', true, null]);
  });

  it('Scenario: Given a failed Post to ServiceNow… to a record the import does not name, when it is shown, then Retry upload is hidden and the page says to post again from that dialog', async () => {
    const view = await shown(
      doneJob(
        uploadOf('failed', [{ number: OTHER, state: 'failed', message: 'Refused (HTTP 403).' }], {
          trigger: 'manual',
          message: `Not uploaded to ${OTHER}: Refused (HTTP 403).`,
        }),
      ),
    );
    assert.deepEqual(
      [view.pill, view.message, view.retry, view.hint],
      [
        'NOT UPLOADED',
        `Not uploaded to ${OTHER}: Refused (HTTP 403).`,
        false,
        `Fix the cause, then post to ${OTHER} again with Post to ServiceNow…`,
      ],
    );
    // The dialog opens on the record the failed post was for, so it can be posted again.
    view.page.node('scanimport-post').click();
    assert.equal(view.page.node('scanimport-snow-avit').value, OTHER);
  });

  it('Scenario: Given an import with its own ISST whose Post to ServiceNow… to another ISST failed, when Post to ServiceNow… is opened from the hint, then the dialog names the record whose post failed, not the import’s own record that already has the report', async () => {
    const own = 'ISST0000001';
    const other = 'ISST0000002';
    const view = await shown(
      doneJob(
        uploadOf('failed', [{ number: other, state: 'failed', message: 'Refused (HTTP 403).' }], {
          trigger: 'manual',
          message: `Not uploaded to ${other}: Refused (HTTP 403).`,
        }),
        { number: own },
      ),
    );
    assert.deepEqual(
      [view.retry, view.hint],
      [false, `Fix the cause, then post to ${other} again with Post to ServiceNow…`],
    );
    view.page.node('scanimport-post').click();
    assert.equal(view.page.node('scanimport-snow-avit').value, other);
  });

  it('Scenario: Given an import mapping findings to two AVITs whose verdict post (made through the API) did not apply one AVIT’s verdict, when it is shown and Post to ServiceNow… is opened, then the hint says to post the mapping again the way it was posted and the dialog names no single AVIT, which would regroup every finding under it', async () => {
    const first = 'AVIT0000001';
    const second = 'AVIT0000002';
    const warning =
      'the false-positive closure was not applied: ServiceNow rejected the AVIT update (HTTP 403).';
    const view = await shown(
      doneJob(
        uploadOf(
          'succeeded',
          [
            { number: first, state: 'succeeded' },
            { number: second, state: 'succeeded', step: 'update-record', warning },
          ],
          {
            trigger: 'manual',
            verdict: true,
            message: `Uploaded to ${first}. Uploaded to ${second}, but ${warning}`,
          },
        ),
        { avit: { 'FR-001': first, 'FR-002': second } },
      ),
    );
    assert.deepEqual(
      [view.retry, view.hint],
      [
        false,
        'Fix the cause, then post the finding-id=AVIT mapping again through the API or MCP client that posted it. Post to ServiceNow… posts to one record.',
      ],
    );
    view.page.node('scanimport-post').click();
    assert.equal(view.page.node('scanimport-snow-avit').value, '');
  });

  it('Scenario: Given an import with its own AVIT whose post of a finding-id=AVIT mapping to one other AVIT (made through the API, so marked mapping) did not apply the verdict, when Post to ServiceNow… is opened, then the hint says to post the mapping again the way it was posted and the dialog names neither that AVIT, which would regroup every finding under it, nor the import’s own', async () => {
    const own = 'AVIT0000001';
    const other = 'AVIT0000002';
    const warning =
      'the work note was not applied: ServiceNow rejected the AVIT update (HTTP 403).';
    const view = await shown(
      doneJob(
        uploadOf('succeeded', [{ number: other, state: 'succeeded', warning }], {
          trigger: 'manual',
          verdict: true,
          mapping: true,
          message: `Uploaded to ${other}, but ${warning}`,
        }),
        { avit: own },
      ),
    );
    assert.deepEqual(
      [view.retry, view.hint],
      [
        false,
        'Fix the cause, then post the finding-id=AVIT mapping again through the API or MCP client that posted it. Post to ServiceNow… posts to one record.',
      ],
    );
    view.page.node('scanimport-post').click();
    assert.equal(view.page.node('scanimport-snow-avit').value, '');
  });

  it('Scenario: Given an import mapping findings to two AVITs whose Post to ServiceNow… to one other AVIT was refused, when Post to ServiceNow… is opened from the hint, then the dialog names that AVIT, as it was posted', async () => {
    const posted = 'AVIT0000003';
    const view = await shown(
      doneJob(
        uploadOf('failed', [{ number: posted, state: 'failed', message: 'Refused (HTTP 403).' }], {
          trigger: 'manual',
          verdict: true,
          message: `Not uploaded to ${posted}: Refused (HTTP 403).`,
        }),
        { avit: { 'FR-001': 'AVIT0000001', 'FR-002': 'AVIT0000002' } },
      ),
    );
    assert.deepEqual(
      [view.retry, view.hint],
      [false, `Fix the cause, then post to ${posted} again with Post to ServiceNow…`],
    );
    view.page.node('scanimport-post').click();
    assert.equal(view.page.node('scanimport-snow-avit').value, posted);
  });

  it('Scenario: Given an upload that succeeded with a warning on the import’s own record and carries only the agreed retryable flag (false, as for every succeeded upload), when it is shown, then Retry upload is hidden and the hint says to post again to that record', async () => {
    const { completable, ...upload } = uploadOf(
      'succeeded',
      [{ number: RECORD, state: 'succeeded', warning: 'its one-page summary was not: refused.' }],
      { message: `Uploaded to ${RECORD}, but its one-page summary was not: refused.` },
    );
    assert.equal(completable, false);
    const view = await shown(doneJob(upload, { number: RECORD }));
    assert.deepEqual([view.retry, view.hint], [false, HINT]);
  });

  it('Scenario: Given a failed upload without the retryable flag, when it is shown, then Retry upload is hidden', async () => {
    const { retryable, ...upload } = uploadOf('failed', [{ number: RECORD, state: 'failed' }]);
    assert.equal(retryable, false);
    const view = await shown(doneJob(upload, { number: RECORD }));
    assert.equal(view.retry, false);
  });

  it('Scenario: Given a mapping to more AVITs than one upload takes, when its failure is shown, then neither Retry upload nor the hint is offered, since the line already says how the mapping can be posted', async () => {
    const message =
      "Not uploaded: This import maps findings to 26 AVITs; an upload attaches the report to at most 25. Post the mapping with POST /api/scan-import/:id/servicenow or the post_import_review MCP tool, which also applies each AVIT's verdict, or download the report from the Report library and attach it in ServiceNow.";
    const view = await shown(doneJob(uploadOf('failed', [], { message })));
    assert.deepEqual([view.message, view.retry, view.hint], [message, false, null]);
  });

  it('Scenario: Given imports whose failed upload is and is not retryable, when the history is listed, then only the retryable one mentions retrying', async () => {
    const items = [
      {
        ...doneJob(uploadOf('failed', [{ number: RECORD, state: 'failed' }], { retryable: true })),
        id: 'a',
      },
      {
        ...doneJob(uploadOf('failed', [{ number: OTHER, state: 'failed' }], { trigger: 'manual' })),
        id: 'b',
      },
    ];
    const page = scanImportPage({ '/api/scan-import': response(items) });
    await settle(8);
    assert.deepEqual(
      page.node('scanimport-history').children.map(row =>
        row
          .querySelectorAll('p')
          .map(line => line.textContent)
          .at(-1),
      ),
      [
        `Not uploaded to ${RECORD}. View the result for the reason and to retry.`,
        `Not uploaded to ${OTHER}. View the result for the reason.`,
      ],
    );
  });
});

describe('Feature: a report attached with a later step failed reads Uploaded, with the warning', () => {
  const warning =
    'its one-page summary was not: ServiceNow rejected the one-page summary upload (HTTP 413). The file is larger than this instance accepts as an attachment; ask the ServiceNow admin to raise the attachment size limit.';
  const partial = (extra = {}) =>
    uploadOf(
      'succeeded',
      [{ number: RECORD, state: 'succeeded', url: RECORD_URL, step: 'upload-summary', warning }],
      { message: `Uploaded to ${RECORD}, but ${warning}`, ...extra },
    );

  it('Scenario: Given the summary upload failed after the report was attached and a retry clears it (completable, not retryable), when it is shown, then the pill reads UPLOADED in the warning tone, the line says what failed, Open record links the record, and Retry upload is offered without the post-again hint', async () => {
    const view = await shown(doneJob(partial({ completable: true }), { number: RECORD }));
    assert.deepEqual(
      [view.pill, view.tone, view.message, view.links, view.retry, view.hint],
      [
        'UPLOADED',
        'operations-pill is-stopped',
        `Uploaded to ${RECORD}, but ${warning}`,
        [RECORD_URL],
        true,
        null,
      ],
    );
  });

  it('Scenario: Given a confirmed AVIT verdict post whose summary failed after the report was attached, so its verdict was not applied, when it is shown, then it reads UPLOADED with what was not applied, links the AVIT, offers no retry, and says to post again', async () => {
    const AVIT = 'AVIT0042599';
    const AVIT_URL = 'https://snow.example.test/nav_to.do?uri=avit.do%3Fsys_id%3D0123456789';
    const verdictWarning =
      'its one-page summary was not, so the false-positive closure was not applied: ServiceNow rejected the one-page summary upload (HTTP 413).';
    const upload = uploadOf(
      'succeeded',
      [
        {
          number: AVIT,
          state: 'succeeded',
          url: AVIT_URL,
          step: 'upload-summary',
          warning: verdictWarning,
        },
      ],
      {
        trigger: 'manual',
        verdict: true,
        message: `Uploaded to ${AVIT}, but ${verdictWarning}`,
      },
    );
    const view = await shown(doneJob(upload, { avit: AVIT }));
    assert.deepEqual(
      [view.pill, view.tone, view.message, view.links, view.retry, view.hint],
      [
        'UPLOADED',
        'operations-pill is-stopped',
        `Uploaded to ${AVIT}, but ${verdictWarning}`,
        [AVIT_URL],
        false,
        `Fix the cause, then post to ${AVIT} again with Post to ServiceNow…`,
      ],
    );
    view.page.node('scanimport-post').click();
    assert.equal(view.page.node('scanimport-snow-avit').value, AVIT);
  });

  it('Scenario: Given the same upload without a summary line, when it is shown, then the line is built from the record’s warning', async () => {
    const view = await shown(doneJob(partial({ message: '' }), { number: RECORD }));
    assert.equal(view.message, `Uploaded to ${RECORD}, but ${warning}`);
  });

  it('Scenario: Given a clean success, when it is shown, then the pill keeps the success tone and no hint is shown', async () => {
    const view = await shown(
      doneJob(
        uploadOf('succeeded', [{ number: RECORD, state: 'succeeded', url: RECORD_URL }], {
          message: `Uploaded to ${RECORD}.`,
        }),
        { number: RECORD },
      ),
    );
    assert.deepEqual([view.tone, view.hint], ['operations-pill is-connected', null]);
  });

  it('Scenario: Given imports whose upload succeeded with a warning, completable and not, when the history is listed, then each row says not every step was applied and only the completable one mentions retrying', async () => {
    const page = scanImportPage({
      '/api/scan-import': response([
        { ...doneJob(partial()), id: 'a' },
        { ...doneJob(partial({ completable: true })), id: 'b' },
      ]),
    });
    await settle(8);
    assert.deepEqual(
      page
        .node('scanimport-history')
        .children.map(row => row.querySelectorAll('p').at(-1).textContent),
      [
        `Uploaded to ${RECORD}, but not every step was applied. View the result for what failed.`,
        `Uploaded to ${RECORD}, but not every step was applied. View the result for what failed and to retry.`,
      ],
    );
  });
});

describe('Feature: the upload outcome is announced through a live region already in the page', () => {
  it('Scenario: Given index.html, when the upload panel is read, then its live region sits outside the hidden panel and the panel itself has no live region', () => {
    const html = publicSource('index.html');
    const live = html.indexOf('id="scanimport-upload-live"');
    const panel = html.indexOf('id="scanimport-upload"');
    const result = html.indexOf('id="scanimport-result"');
    assert.ok(live > 0 && live < panel, 'the live region comes before the upload panel');
    const tag = html.slice(html.lastIndexOf('<', live), html.indexOf('>', live) + 1);
    assert.match(tag, /aria-live="polite"/);
    assert.match(tag, /class="operations-sr-only"/);
    assert.doesNotMatch(tag, /\shidden\b/);
    assert.doesNotMatch(html.slice(panel, result), /aria-live/, 'no live region inside the panel');
  });

  it('Scenario: Given triage ends with the upload already failed (no credentials saved), when the first done answer is shown, then the live region carries the upload line', async () => {
    const message = `Not uploaded to ${RECORD}: ServiceNow is not connected for this profile. No client ID and secret are saved.`;
    const view = await shown(
      doneJob(
        uploadOf('failed', [{ number: RECORD, state: 'failed', step: 'credentials' }], {
          message,
          retryable: true,
        }),
        { number: RECORD },
      ),
    );
    assert.equal(view.live, message);
    assert.equal(view.message, message);
  });

  it('Scenario: Given an import without an upload, when it is shown, then the live region stays empty', async () => {
    const view = await shown(doneJob(null));
    assert.equal(view.live, '');
  });
});

describe('Feature: pressing Retry upload keeps the keyboard focus in the upload panel', () => {
  const failed = () =>
    doneJob(
      uploadOf('failed', [{ number: RECORD, state: 'failed', message: 'HTTP 503.' }], {
        message: `Not uploaded to ${RECORD}: HTTP 503.`,
        retryable: true,
      }),
      { number: RECORD },
    );

  it('Scenario: Given index.html, when the upload line is read, then it can take the focus from a script but is not in the tab order', () => {
    const html = publicSource('index.html');
    const at = html.indexOf('id="scanimport-upload-message"');
    const tag = html.slice(html.lastIndexOf('<', at), html.indexOf('>', at) + 1);
    assert.match(tag, /\stabindex="-1"/);
  });

  it('Scenario: Given a focused Retry upload, when it is pressed and the retry is accepted, then the button is hidden and the focus is on the upload line, which says the upload waits, not on the page', async () => {
    const pending = doneJob(
      uploadOf('pending', [{ number: RECORD, state: 'pending' }], {
        trigger: 'retry',
        attempts: 2,
        message: `Waiting to upload the report to ${RECORD}.`,
      }),
      { number: RECORD },
    );
    const view = await shown(failed(), [], {
      '/api/scan-import/job-1/upload': response(pending),
    });
    const { node, document } = view.page;
    const retry = node('scanimport-upload-retry');
    retry.focus();
    retry.click();
    await settle(6);
    assert.equal(retry.hidden, true);
    assert.equal(document.activeElement, node('scanimport-upload-message'));
    assert.equal(document.activeElement.textContent, `Waiting to upload the report to ${RECORD}.`);
  });

  it('Scenario: Given a focused Retry upload, when the retry is refused (500), then the server text is shown and the usable button has the focus again', async () => {
    const view = await shown(failed(), [], {
      '/api/scan-import/job-1/upload': response({ error: 'Runner busy.' }, { status: 500 }),
    });
    const { node, document } = view.page;
    const retry = node('scanimport-upload-retry');
    retry.focus();
    retry.click();
    await settle(6);
    assert.deepEqual(
      [retry.hidden, retry.disabled, node('scanimport-upload-error').textContent],
      [false, false, 'Could not retry the upload: Runner busy.'],
    );
    assert.equal(document.activeElement, retry);
  });

  it('Scenario: Given Retry upload is pressed without the focus (a pointer in a browser that does not focus buttons), when the retry is accepted, then the focus is not moved', async () => {
    const view = await shown(failed(), [], {
      '/api/scan-import/job-1/upload': response(failed()),
    });
    const { node, document } = view.page;
    const search = node('scanimport-avit');
    search.focus();
    node('scanimport-upload-retry').click();
    await settle(6);
    assert.equal(document.activeElement, search);
  });
});

describe('Feature: in the web portal, the finished import says when the shared Report library did not take its report', () => {
  const WEB = { web: true };
  const LIBRARY = '/api/library/reports?mine=1&limit=1';
  const FINDINGS = '/api/library/findings?report=rep-9&limit=1';
  const REASON = 'The report has 5001 findings; the library accepts at most 5000';
  const IN_LIBRARY =
    'Triage complete · 12 findings. Posted to Findings; the report is in the Report library.';
  const library = unpublished => ({
    [LIBRARY]: response({ reports: [], total: 0, offset: 0, limit: 1, unpublished }),
  });
  const status = view => view.page.node('scanimport-status');
  const libraryReads = view =>
    view.page.requests
      .filter(request => request.url.startsWith('/api/library/'))
      .map(request => request.url);
  // The page's further library reads wait 2.5, 5, 10 and 20 s; the poll's own timers are 1 and 3 s.
  const RECHECKS = new Set([2500, 5000, 10000, 20000]);
  /** Timers that fire only when the test says so: fire() runs the waiting library re-reads. */
  function manualTimers() {
    const waiting = [];
    return {
      timers: { setTimeout: (callback, ms) => waiting.push({ callback, ms }) },
      waiting: () => waiting.filter(timer => RECHECKS.has(timer.ms)).length,
      async fire() {
        const due = waiting.filter(timer => RECHECKS.has(timer.ms));
        waiting.splice(0, waiting.length, ...waiting.filter(timer => !RECHECKS.has(timer.ms)));
        for (const timer of due) timer.callback();
        await settle(8);
      },
    };
  }

  it('Scenario: Given the web portal and the library lists this import’s report among the viewer’s unpublished ones, when the finished import is shown, then the status says the report was not added to the shared Report library and why, as a warning', async () => {
    const view = await shown(
      doneJob(null),
      [],
      library([{ id: 'rep-9', title: 'scan.pdf', reason: REASON }]),
      { profile: WEB },
    );
    assert.equal(
      status(view).textContent,
      `Triage complete · 12 findings. The report was not added to the shared Report library. ${REASON}.`,
    );
    assert.equal(status(view).classList.contains('fp-status-warn'), true);
    // The report's findings are asked for first (the gateway then syncs a report it lacks urgently).
    assert.deepEqual(libraryReads(view), [FINDINGS, LIBRARY]);
  });

  it('Scenario: Given the web portal and the library refuses the report only after the import finished (its sync was still running), when the page reads the library again, then the status says the report was not added and why', async () => {
    const clock = manualTimers();
    let refused = false;
    const view = await shown(
      doneJob(null),
      [],
      {
        [LIBRARY]: () =>
          response({
            reports: [],
            total: 0,
            offset: 0,
            limit: 1,
            unpublished: refused ? [{ id: 'rep-9', title: 'scan.pdf', reason: REASON }] : [],
          }),
      },
      { profile: WEB, timers: clock.timers },
    );
    assert.equal(status(view).textContent, IN_LIBRARY);
    refused = true;
    await clock.fire();
    assert.equal(
      status(view).textContent,
      `Triage complete · 12 findings. The report was not added to the shared Report library. ${REASON}.`,
    );
    assert.deepEqual(libraryReads(view), [FINDINGS, LIBRARY, FINDINGS, LIBRARY]);
    assert.equal(clock.waiting(), 0);
  });

  it('Scenario: Given the web portal and a library that neither holds nor names the report, when the page has read it five times, then it stops reading and keeps the status', async () => {
    const clock = manualTimers();
    const view = await shown(doneJob(null), [], library([]), {
      profile: WEB,
      timers: clock.timers,
    });
    for (let round = 0; round < 6; round++) await clock.fire();
    assert.equal(libraryReads(view).length, 10);
    assert.equal(clock.waiting(), 0);
    assert.equal(status(view).textContent, IN_LIBRARY);
  });

  it('Scenario: Given the web portal and a library that holds the report’s findings, when the finished import is shown, then the status says the report is in the Report library and the library is not read again', async () => {
    const clock = manualTimers();
    const view = await shown(
      doneJob(null),
      [],
      {
        ...library([]),
        [FINDINGS]: response({ findings: [{ id: 'F-1' }], total: 12, offset: 0, limit: 1 }),
      },
      { profile: WEB, timers: clock.timers },
    );
    assert.equal(status(view).textContent, IN_LIBRARY);
    assert.equal(clock.waiting(), 0);
    assert.deepEqual(libraryReads(view), [FINDINGS, LIBRARY]);
  });

  for (const [reason, expected] of [
    [
      'Not updated: the library holds at most 50 reports of one member. Delete one to share more.',
      'Posted to Findings; the report is in the Report library, but its latest changes were not added. The library holds at most 50 reports of one member. Delete one to share more.',
    ],
    [
      'Not updated yet: your profile did not answer. The library tries again later.',
      'Posted to Findings; the report is in the Report library, but its latest changes are not there yet. Your profile did not answer. The library tries again later.',
    ],
    [
      'Not published yet: your profile did not answer. The library tries again later.',
      'The report is not in the shared Report library yet. Your profile did not answer. The library tries again later.',
    ],
    [
      'Not published: the report is too large for the library (its findings come to more than 8 MB).',
      'The report was not added to the shared Report library. The report is too large for the library (its findings come to more than 8 MB).',
    ],
  ])
    it(`Scenario: Given the web portal and the library names this import’s report with "${reason.split(':')[0]}", when the finished import is shown, then the status says what the library did with it and why, as a warning`, async () => {
      const view = await shown(
        doneJob(null),
        [],
        library([{ id: 'rep-9', title: 'scan.pdf', reason }]),
        { profile: WEB },
      );
      assert.equal(status(view).textContent, `Triage complete · 12 findings. ${expected}`);
      assert.equal(status(view).classList.contains('fp-status-warn'), true);
    });

  it('Scenario: Given the web portal and a library that has not published the report yet and tries again, when a later read finds it holds the report, then the status says the report is in the Report library again', async () => {
    const clock = manualTimers();
    let held = false;
    const view = await shown(
      doneJob(null),
      [],
      {
        [FINDINGS]: () => response({ findings: [], total: held ? 12 : 0, offset: 0, limit: 1 }),
        [LIBRARY]: () =>
          response({
            reports: [],
            total: 0,
            offset: 0,
            limit: 1,
            unpublished: held
              ? []
              : [
                  {
                    id: 'rep-9',
                    title: 'scan.pdf',
                    reason:
                      'Not published yet: your profile did not answer. The library tries again later.',
                  },
                ],
          }),
      },
      { profile: WEB, timers: clock.timers },
    );
    assert.match(status(view).textContent, /not in the shared Report library yet/);
    held = true;
    await clock.fire();
    assert.equal(status(view).textContent, IN_LIBRARY);
    assert.equal(status(view).classList.contains('fp-status-warn'), false);
    assert.equal(clock.waiting(), 0);
  });

  it('Scenario: Given the web portal and the library lists only another report as unpublished, when the finished import is shown, then the status keeps saying the report is in the Report library', async () => {
    const view = await shown(
      doneJob(null),
      [],
      library([{ id: 'rep-other', title: 'other.pdf', reason: REASON }]),
      { profile: WEB },
    );
    assert.equal(status(view).textContent, IN_LIBRARY);
    assert.equal(status(view).classList.contains('fp-status-warn'), false);
  });

  it('Scenario: Given the web portal and the library cannot be read, when the finished import is shown, then the status is unchanged and the library is not read again', async () => {
    const clock = manualTimers();
    const view = await shown(
      doneJob(null),
      [],
      { [LIBRARY]: response({ error: 'Unavailable.' }, { status: 503 }) },
      { profile: WEB, timers: clock.timers },
    );
    assert.equal(status(view).textContent, IN_LIBRARY);
    assert.equal(clock.waiting(), 0);
  });

  it('Scenario: Given the web portal, when the same finished import is followed again, then the library is read once for that report', async () => {
    const view = await shown(
      doneJob(null),
      [],
      library([{ id: 'rep-9', title: 'scan.pdf', reason: REASON }]),
      { profile: WEB },
    );
    view.page.document.dispatchEvent(
      new DetailEvent('threatlint:triage-accepted', {
        detail: { id: 'job-1', status: 'queued', source: 'mobsf', title: 'scan.pdf' },
      }),
    );
    await settle(8);
    assert.deepEqual(libraryReads(view), [FINDINGS, LIBRARY]);
    assert.match(status(view).textContent, /not added to the shared Report library/);
  });

  it('Scenario: Given the web portal and an import whose library check is waiting, when another import and then the first one are followed, then only the newest check reads the library again', async () => {
    const clock = manualTimers();
    const view = await shown(
      doneJob(null),
      [],
      {
        ...library([]),
        '/api/scan-import/job-2': response(doneJob(null, { id: 'job-2', reportId: 'rep-8' })),
      },
      { profile: WEB, timers: clock.timers },
    );
    for (const id of ['job-2', 'job-1']) {
      view.page.document.dispatchEvent(
        new DetailEvent('threatlint:triage-accepted', {
          detail: { id, status: 'queued', source: 'mobsf', title: 'scan.pdf' },
        }),
      );
      await settle(8);
    }
    const before = libraryReads(view).length;
    await clock.fire();
    assert.deepEqual(libraryReads(view).slice(before), [FINDINGS, LIBRARY]);
  });

  it('Scenario: Given the desktop Workbench, when the finished import is shown, then the library is not read and the status says the report is in the Report library', async () => {
    const view = await shown(
      doneJob(null),
      [],
      library([{ id: 'rep-9', title: 'scan.pdf', reason: REASON }]),
    );
    assert.equal(libraryReads(view).length, 0);
    assert.equal(status(view).textContent, IN_LIBRARY);
  });

  it('Scenario: Given a desktop signed in to a team library, when the finished import is shown, then the library is read as in the web portal and the status says why it did not take the report', async () => {
    const view = await shown(
      doneJob(null),
      [],
      library([{ id: 'rep-9', title: 'scan.pdf', reason: REASON }]),
      { profile: { web: false, shared: true } },
    );
    assert.deepEqual(libraryReads(view), [FINDINGS, LIBRARY]);
    assert.equal(
      status(view).textContent,
      `Triage complete · 12 findings. The report was not added to the shared Report library. ${REASON}.`,
    );
  });

  it('Scenario: Given a desktop whose team library sign-in is not active, when the finished import is shown, then the library is not read', async () => {
    const view = await shown(
      doneJob(null),
      [],
      library([{ id: 'rep-9', title: 'scan.pdf', reason: REASON }]),
      { profile: { web: false, shared: false } },
    );
    assert.equal(libraryReads(view).length, 0);
    assert.equal(status(view).textContent, IN_LIBRARY);
  });
});
