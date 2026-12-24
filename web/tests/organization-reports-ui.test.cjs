'use strict';

// The Findings page of a desktop with an organization open (web/public/workbench-reports.js): the
// organization's name in its texts, who may delete, an answer for another organization than the page
// was loaded with, and the person's reports that wait here to be delivered (waiting). Every scenario boots the real shell against the fake
// DOM; the library answers in the shapes GET /api/library/* gives with an organization open.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { descendants, publicSource } = require('./helpers/dom.cjs');
const { buttonIn, reply } = require('./helpers/shell-fixture.cjs');
const {
  ACME,
  BETA,
  HERE,
  THEIRS,
  report,
  finding,
  open,
  asked,
  shown,
  summary,
  press,
} = require('./helpers/organization-reports-page.cjs');
const { parseCss } = require('./helpers/css-reader.cjs');

const deletes = page =>
  descendants(page.node('report-list'), item => item.textContent === 'Delete…').length;

describe('Feature: the Findings page names the open organization', () => {
  it('Scenario: Given an analyst in Acme, when the page opens, then it says who sees the reports, shows owners, and any report can be deleted', async () => {
    const page = await open();
    assert.equal(summary(page), '2 findings in 2 reports that everyone in Acme sees.');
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
      ['/api/library/reports/r2?organization=org_acme'],
    );
  });

  it('Scenario: Given each role, when the page opens, then a viewer deletes none, also not their own, and an analyst or administrator any', async () => {
    for (const [role, count] of [
      ['viewer', 0],
      ['analyst', 2],
      ['administrator', 2],
      ['owner', 0],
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
    assert.equal(shown(page, 'findings-owner-heading'), false);
    buttonIn(page.node('report-list'), 'Delete…').click();
    await page.flush();
    assert.equal(
      page.confirmations.at(-1),
      'Delete "Payments threat model" from the report library? Downloaded copies and tracker attachments will remain.',
    );
    // The page showed this computer's library, so that is what it asks to delete from.
    assert.equal(
      page.requests.find(request => request.method === 'DELETE').url,
      '/api/library/reports/r1?organization=none',
    );
  });

  it('Scenario: Given an organization whose name holds markup, when the page opens, then it is text', async () => {
    const page = await open({ organization: { ...ACME, name: '<img onerror>' } });
    assert.match(summary(page), /everyone in <img onerror> sees\.$/);
    assert.equal(page.node('reports-workspace').children.length, 0);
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

  /** The server's answer to a DELETE from a page whose organization is not the open one. */
  const CHANGED = request =>
    request.method === 'DELETE'
      ? reply(
          { error: 'The open organization has changed.', code: 'organization_changed' },
          { status: 409 },
        )
      : undefined;
  const deletedFrom = async page => {
    const since = page.requests.length;
    buttonIn(page.node('report-list').children[0], 'Delete…').click();
    await page.flush();
    return page.after(since).filter(request => request.method === 'DELETE');
  };

  it('Scenario: Given a page left open after a switch, a sign-out or an opened organization in another window, when a report is deleted, then the request names what the page was loaded with, is refused, and the page loads again', async () => {
    for (const [organization, active, status, named, said] of [
      [ACME, true, { organization: { active: BETA } }, 'org_acme', /Acme is no longer open/],
      [ACME, true, { state: 'signed_out' }, 'org_acme', /Acme is no longer open/],
      [null, false, { organization: { active: ACME } }, 'none', /An organization was opened/],
    ]) {
      const page = await open({ organization, active, answer: {}, route: CHANGED });
      page.live.status = status;
      const deletes = await deletedFrom(page);
      assert.deepEqual(
        deletes.map(request => request.url),
        [`/api/library/reports/r1?organization=${named}`],
      );
      assert.equal(page.reloads(), 1);
      assert.match(page.toast(), said);
      assert.equal(page.node('report-list').children.length, 2, 'nothing is shown as deleted');
    }
  });

  it('Scenario: Given a refused delete, when the status still names Acme, then the reason shows, nothing loads again and the button works', async () => {
    const page = await open({ route: CHANGED });
    assert.equal((await deletedFrom(page)).length, 1);
    assert.equal(page.reloads(), 0);
    assert.match(page.toast(), /The open organization has changed\./);
    page.live.route = undefined;
    assert.equal((await deletedFrom(page)).length, 1);
    assert.match(page.toast(), /Report deleted from the library/);
  });

  it('Scenario: Given a review that runs in this window, when a delete is refused after a switch, then the page waits for the review', async () => {
    const page = await open({ route: CHANGED });
    page.sockets[0].open();
    await page.flush();
    page.node('start-run').click();
    await page.flush();
    page.live.status = { state: 'signed_in', organization: { active: BETA } };
    await deletedFrom(page);
    assert.equal(page.reloads(), 0);
    assert.match(page.toast(), /loads again when the review that is running here ends/);
  });

  it('Scenario: Given a library without organizations (0001, the email code) or the web portal, when a report is deleted, then the request is as before', async () => {
    for (const [web, sharedLibrary] of [
      [false, { configured: true, method: 'github', schema: '0001' }],
      [false, { configured: true, method: 'email' }],
      [true, null],
    ]) {
      const page = await open({ organization: null, answer: {}, web, sharedLibrary });
      assert.deepEqual(
        (await deletedFrom(page)).map(request => request.url),
        ['/api/library/reports/r1'],
      );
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
    assert.equal(contexts.at(-1)?.running, true, `the review did not start: ${page.toast()}`);
    const sent = page.sockets[0].sent.at(-1);
    assert.deepEqual([sent.action, sent.organization], ['run_pipeline', ACME.id]);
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

  it('Scenario: Given shared-organizations.js is there, when an answer is for another organization, then the page leaves the reload to it: it hears the status', async () => {
    const page = await open();
    const read = [];
    page.window.ThreatlintSharedLibrary = {
      status: () => page.live.status,
      api: async url => {
        read.push(url);
        return page.live.status;
      },
    };
    page.live.answer = { organization: HERE(BETA) };
    page.live.status = { state: 'signed_in', organization: { active: BETA } };
    await press(page, 'refresh-reports');
    assert.ok(read.length > 0 && read.every(url => url === '/api/shared-library'));
    assert.equal(page.reloads(), 0);
    assert.match(
      page.node('report-list').textContent,
      /Acme is no longer open on this computer\. Load the page again\./,
    );
  });

  it('Scenario: Given Run pipeline, when it is refused because another organization is open, then the reason stays: the library is not read, which would load the page again', async () => {
    for (const [code, reads] of [
      ['organization_changed', 0],
      [undefined, 1],
    ]) {
      const page = await open();
      let refusals = 0;
      page.document.addEventListener('threatlint:start-refused', () => (refusals += 1));
      page.sockets[0].open();
      page.node('start-run').click();
      await page.flush();
      page.live.answer = { organization: HERE(BETA) };
      page.live.status = { state: 'signed_in', organization: { active: BETA } };
      const since = page.requests.length;
      page.sockets[0].receive({ type: 'error', code, message: 'Nothing was started.' });
      await page.flush();
      assert.equal(asked(page, '/api/library/facets', since).length, reads);
      assert.equal(page.reloads(), reads);
      assert.equal(refusals, 1 - reads);
      assert.match(page.node('activity-log').textContent, /Nothing was started\./);
    }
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

describe('Feature: the library is the organization’s alone', () => {
  it('Scenario: Given an empty library, when the page opens, then an analyst is told how to start and a viewer who does', async () => {
    for (const [role, starts] of [
      ['analyst', true],
      ['viewer', false],
    ]) {
      const page = await open({ organization: { ...ACME, role }, reports: [], findings: [] });
      for (const id of ['findings-empty', 'report-list']) {
        const said = page.node(id).textContent;
        assert.equal(/Run a specialist from Review code/.test(said), starts, `${id} ${role}`);
        assert.equal(
          said.includes(
            'There are no reports from Acme yet. Its analysts and administrators start the reviews.',
          ),
          !starts,
          `${id} ${role}`,
        );
      }
    }
  });

  it('Scenario: Given reports that the library refused, when the page opens, then the lines and their list name Acme’s library; without an organization it is the shared one', async () => {
    const unpublished = [
      { id: 'r7', title: 'One', reason: 'Too large.' },
      { id: 'r8', title: 'Two', reason: 'Not updated: It is full.' },
    ];
    const acme = await open({ answer: { organization: HERE(ACME), unpublished } });
    const list = acme.node('library-unpublished');
    assert.match(list.textContent, /Not in Acme’s library: One — Too large\./);
    assert.match(list.textContent, /Not updated in Acme’s library: Two — It is full\./);
    assert.match(list.getAttribute('aria-label'), /Acme’s library/);
    const email = await open({ organization: null, answer: { unpublished } });
    assert.match(
      email.node('library-unpublished').textContent,
      /Not in the shared library: One — Too large\./,
    );
  });

  it('Scenario: Given the source filters, when they are read, then they name no source that nothing saves yet', () => {
    for (const id of ['findings-source', 'library-source']) {
      const from = publicSource('index.html').indexOf(`id="${id}"`);
      assert.ok(from > 0, id);
      const markup = publicSource('index.html').slice(from);
      assert.doesNotMatch(
        markup.slice(0, markup.indexOf('</select')),
        /runtime-scan|security-scan/,
      );
    }
  });

  it('Scenario: Given the web portal, when its profile names an organization, then it is not one of a team library', async () => {
    const page = await open({ web: true, answer: {} });
    assert.doesNotMatch(summary(page), /Acme/);
  });

  it('Scenario: Given the email code library, when the page opens, then its texts are as before', async () => {
    const page = await open({ organization: null, answer: {} });
    assert.match(summary(page), /shared with every member of your team’s library\.$/);
  });

  it('Scenario: Given a notice of the answer, when it shows, then it is text in both lists, and goes with the next answer', async () => {
    const notice =
      '2 reports wait on this computer to be delivered to Acme: <b>Acme</b> is suspended.';
    const page = await open({ answer: { organization: HERE(ACME), notice } });
    for (const id of ['library-notice', 'findings-notice']) {
      assert.equal(shown(page, id), true);
      assert.equal(page.node(id).textContent, notice);
      assert.equal(page.node(id).children.length, 0);
    }
    page.live.answer = { organization: HERE(ACME) };
    await press(page, 'refresh-reports');
    for (const id of ['library-notice', 'findings-notice']) assert.equal(shown(page, id), false);
  });
});

describe('Feature: a report of Acme is not said to be on this computer only', () => {
  const place = async organization => {
    const page = await open({
      organization,
      route: ({ url }) => (url === '/api/session/s1/reports' ? reply([{ id: 'r1' }]) : undefined),
    });
    return page.node('stat-reports-note').textContent;
  };
  it('Scenario: Given a workspace with a report, when Review code counts it, then it is saved for Acme while Acme is open, and locally with no organization', async () => {
    assert.equal(await place(ACME), 'Saved for Acme · ready for handoff');
    assert.equal(await place(null), 'Saved locally · ready for handoff');
  });
});

describe('Feature: a report that waits to be delivered is shown as that', () => {
  const WAITING = report({
    id: 'r9',
    title: 'MobSF import',
    waiting: true,
    sessionId: 's1',
    previewUrl: '/api/library/reports/r9',
  });

  it('Scenario: Given Acme cannot be reached, when the lists show what waits here, then each row says that it is not delivered yet', async () => {
    const page = await open({
      reports: [WAITING],
      findings: [finding(WAITING)],
      answer: { organization: HERE(ACME), notice: 'Acme cannot be reached.' },
    });
    const [row] = page.node('findings-rows').children;
    assert.equal(row.children[6].textContent, 'The OctocatYoursNot delivered yet');
    assert.match(page.node('report-list').textContent, /Not delivered yet/);
    buttonIn(page.node('report-list'), 'Delete…').click();
    await page.flush();
    assert.equal(
      page.confirmations.at(-1),
      'Delete "MobSF import" from the report library? Downloaded copies and tracker attachments will remain.',
    );
  });

  it('Scenario: Given Acme cannot be reached and nothing waits here, when the page opens, then no role is told that Acme has no reports or how to start', async () => {
    for (const role of ['viewer', 'analyst']) {
      const page = await open({
        organization: { ...ACME, role },
        ...{ reports: [], findings: [] },
        answer: { organization: HERE(ACME), waiting: true, notice: 'Acme cannot be reached.' },
      });
      for (const id of ['findings-empty', 'report-list']) {
        const said = page.node(id).textContent;
        assert.match(said, /The reports of Acme are shown when it can be reached again\./, id);
        assert.doesNotMatch(said, /There are no reports|Run a specialist/, `${id} ${role}`);
      }
    }
  });

  it('Scenario: Given Acme cannot be reached, when the page says what it shows, then it is what waits here, never what everyone in Acme sees', async () => {
    const answer = { organization: HERE(ACME), waiting: true, mine: { reports: 1, findings: 1 } };
    const one = await open({ reports: [WAITING], findings: [finding(WAITING)], answer });
    assert.equal(
      summary(one),
      '1 finding in 1 report that waits on this computer to be delivered to Acme.',
    );
    const two = await open({ answer });
    assert.match(
      summary(two),
      /in 2 reports that wait on this computer to be delivered to Acme\.$/,
    );
  });

  it('Scenario: Given a report that waits is listed with its saved copy’s address, when it is opened from its card or from a finding, then the library is asked, which knows that it waits, and the reader says so', async () => {
    const saved = { ...WAITING, previewUrl: '/api/report/s1/appsec-threat-modeler/9/json' };
    const page = await open({
      reports: [saved],
      findings: [finding(saved)],
      route: request =>
        request.method === 'GET' && request.url === '/api/library/reports/r9'
          ? reply({ ...saved, markdown: '# Report', findings: [], organization: HERE(ACME) })
          : undefined,
    });
    for (const [place, label] of [
      ['report-list', 'Read report ↗'],
      ['findings-rows', 'Unauthenticated refund endpoint'],
    ]) {
      page.node('report-dialog').open = false;
      page.node('report-quality').replaceChildren();
      buttonIn(page.node(place), label).click();
      await page.flush();
      assert.match(
        page.node('report-quality').textContent,
        /Not delivered yet: this report/,
        label,
      );
    }
    assert.deepEqual(asked(page, '/api/report/'), []);
  });

  it('Scenario: Given the labels of a finding and the line under a start button, when they are drawn, then the labels do not touch, and the focus ring of the line’s button stays off the text above', () => {
    const { rules } = parseCss(publicSource('styles.css'));
    const valueOf = (selector, property) =>
      rules
        .filter(rule => rule.selector.split(',').includes(selector))
        .flatMap(rule => rule.declarations)
        .findLast(declaration => declaration.property === property)?.value;
    for (const label of ['.library-yours', '.library-elsewhere'])
      assert.equal(valueOf(`.library-table ${label}`, 'margin-left'), '6px', label);
    assert.equal(valueOf('.results-line .text-button:focus-visible', 'outline-offset'), '0');
  });

  it('Scenario: Given the reader opens such a report, when it shows, then it says so and has the actions of a saved copy', async () => {
    const page = await open({
      route: request =>
        request.method === 'GET' && request.url === '/api/library/reports/r9'
          ? reply({
              ...WAITING,
              markdown: '# Report',
              findings: [{ id: 'M-1', title: 'One', severity: 'HIGH', body: '' }],
              organization: HERE(ACME),
            })
          : undefined,
    });
    page.emit('threatlint:open-report', { reportId: 'r9' });
    await page.flush();
    assert.equal(page.node('report-dialog').open, true);
    const said = page.node('report-quality').textContent;
    assert.match(said, /Not delivered yet: this report is on this computer only\./);
    assert.doesNotMatch(said, /Saved by|another computer/);
    assert.equal(shown(page, 'report-ask'), true);
  });
});

describe('Feature: a member works on another member’s report', () => {
  const HOSTILE = '<img src=x onerror=alert(1)>';
  const findings = [{ id: 'CR-1', title: 'One', severity: 'HIGH', body: '' }];
  const COPY = '/api/report/s7/appsec-threat-modeler/1/json';
  /** The reader on Alice's report, whose library version is `live.version` by now. */
  async function reader({ superseded = false, ...options } = {}) {
    const library = { version: 'v1', status: 200 };
    const copy = {
      ...{ ...THEIRS, owner: undefined, mine: undefined, sessionId: 's7', previewUrl: COPY },
      ...{ markdown: `# Review ${HOSTILE}`, findings },
      copyOf: { report: 'r2', version: 'v1', title: HOSTILE, owner: HOSTILE, superseded },
    };
    const page = await open({
      route: ({ method, url }) => {
        const { pathname } = new URL(url, 'http://workbench.test');
        if (pathname === '/api/library/reports/r2')
          return reply({ ...THEIRS, markdown: '# Review', findings, organization: HERE(ACME) });
        if (pathname === COPY) return reply(copy);
        if (pathname !== '/api/working-copies/r2') return undefined;
        const { version, status } = library;
        return method === 'POST'
          ? reply(status === 200 ? { previewUrl: COPY } : { error: 'Not now.' }, { status })
          : reply({ organization: HERE(ACME), version });
      },
      ...options,
    });
    page.emit('threatlint:open-report', { reportId: 'r2' });
    await page.flush();
    page.said = () => page.node('report-quality').textContent;
    page.work = async (label = 'Work on this report') => {
      buttonIn(page.node('report-quality'), label).click();
      await page.flush();
    };
    return Object.assign(page, { library });
  }
  const offers = page =>
    descendants(page.node('report-quality'), item => /^Work on /.test(item.textContent)).length;

  it('Scenario: Given Alice’s report, when the octocat works on it, then the request names Acme, and the copy has the actions, says whose it is as text, and that no source is here', async () => {
    const page = await reader();
    assert.match(page.said(), /Saved by Alice\. To ask about it, triage it or get a one pager/);
    assert.equal(shown(page, 'report-ask'), false);
    await page.work();
    const [made] = asked(page, '/api/working-copies/').filter(({ method }) => method === 'POST');
    assert.equal(made.url, '/api/working-copies/r2?organization=org_acme');
    assert.ok(page.said().includes(`Your working copy of ${HOSTILE}'s report.`));
    assert.match(page.said(), /The source code is not on this computer\./);
    assert.equal(shown(page, 'report-ask'), true);
    assert.match(page.node('report-findings').textContent, /Triage finding/);
    assert.equal(offers(page), 0);
  });

  for (const [what, options, version, said, work] of [
    ['was published again', {}, 'v2', /There is a newer version of this report\./, true],
    ['was deleted', {}, null, /This report was deleted from the library\./, true],
    ['has a newer copy here', { superseded: true }, 'v1', /There is a newer version/, false],
  ])
    it(`Scenario: Given a working copy, when the report ${what}, then the reader says so`, async () => {
      const page = await reader(options);
      page.library.version = version;
      await page.work();
      assert.match(page.said(), said);
      assert.equal(offers(page), version === null ? 0 : 1);
      assert.equal(shown(page, 'report-ask'), work);
    });

  it('Scenario: Given a viewer, or no organization open, when the reader shows another member’s report, then work on it is not offered; a refusal is shown and the button works again', async () => {
    for (const options of [{ review: false }, { organization: null, answer: {} }]) {
      const page = await reader(options);
      assert.match(page.said(), /run in the owner's Workbench, so they are not offered here/);
      assert.equal(offers(page), 0);
    }
    const page = await reader();
    page.library.status = 503;
    await page.work();
    assert.match(page.node('toast').textContent, /Not now\./);
    assert.equal(buttonIn(page.node('report-quality'), 'Work on this report').disabled, false);
  });
});
