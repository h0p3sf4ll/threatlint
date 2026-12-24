'use strict';

// Feature: the shared triage decisions on the pages that show a finding (web/public/
// organization-decisions.js with workbench-reports.js and finding-intelligence.js): the newest one, who
// made it and when, its history, and what changes by itself when a colleague decides. The server's
// answers are those of organization-decisions.test.cjs.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  createDocument,
  descendants,
  idsFromIndexHtml,
  loadPublicScript,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { reply } = require('./helpers/shell-fixture.cjs');
const {
  ACME,
  HERE,
  THEIRS,
  asked,
  finding,
  open,
  report,
} = require('./helpers/organization-reports-page.cjs');

const AT = Date.parse('2026-12-20T10:00:00.000Z');
const WHEN = new Date(AT).toLocaleString();
const HOSTILE = '<img src=x onerror=alert(1)>';

const decision = (id, more = {}) => ({
  ...{ id, disposition: 'TRUE POSITIVE', reason: `Reason ${id}`, safeBehavior: '' },
  ...{ by: { githubId: 2, login: 'alice' }, at: AT },
  evidence: [
    {
      ...{ path: 'src/refunds.js', line: 41, reference: '', quote: HOSTILE, kind: 'source' },
      ...{ verified: true, method: 'Read the source', refutes: null },
    },
  ],
  basis: [{ claim: 'It is reachable.', evidence: [{ decision: id, position: 0 }] }],
  ...more,
});

/** The Findings page with Acme open, over what `live.decisions` says about THEIRS' only finding. */
async function acmePage({ decisions = [decision(4)], ...options } = {}) {
  const live = { decisions, change: 1, fingerprint: 'f1', more: {}, down: null };
  const row = { position: 0, findingId: 'CR-1', fingerprint: 'f1' };
  const reader = {
    ...THEIRS,
    markdown: '# Review\n',
    findings: [{ ...finding(THEIRS), id: 'CR-1', fingerprint: 'f1', body: 'Body' }],
    organization: HERE(ACME),
  };
  const about = () => ({
    ...{ organization: HERE(ACME), available: true, change: live.change, current: true, at: AT },
    ...live.more,
  });
  const answers = {
    '/api/organization/changes': () => ({
      organization: HERE(ACME),
      changes: { library: 1, decisions: live.change },
    }),
    '/api/organization/decisions': () => {
      const newest = live.decisions.at(-1);
      const said = newest && { decision: newest.id, disposition: newest.disposition };
      const { by, at } = newest ?? {};
      return {
        ...about(),
        findings: newest ? [{ ...row, report: THEIRS.id, ...said, by, at }] : [],
      };
    },
    [`/api/organization/decisions/${THEIRS.id}`]: () => ({
      ...{ ...about(), report: THEIRS.id, version: 'v1', decisions: live.decisions },
      findings: live.decisions.length
        ? [{ ...row, decisions: live.decisions.map(({ id }) => id) }]
        : [],
    }),
    [`/api/library/reports/${THEIRS.id}`]: () => reader,
  };
  const page = await open({
    helpers: ['organization-decisions.js'],
    findings: [
      finding(report(), { position: 0, fingerprint: 'f0' }),
      finding(THEIRS, { id: 'CR-1', position: 0, fingerprint: 'f1' }),
    ],
    route: request => {
      const path = new URL(request.url, 'http://workbench.test').pathname;
      if (!answers[path]) return undefined;
      return live.down && path.startsWith('/api/organization/')
        ? reply(live.down, { status: 503 })
        : reply(answers[path]());
    },
    ...options,
  });
  page.live.decided = live;
  page.cells = () =>
    page.node('findings-rows').children.map(cells => cells.children[3].textContent);
  /** What the page does every minute: it asks for the change numbers. */
  page.again = async () => {
    await page.window.ThreatlintDecisions.check();
    await page.flush();
  };
  page.openTheirs = async () => {
    const [link] = descendants(page.node('findings-rows').children[1], item =>
      String(item.className).includes('library-finding-open'),
    );
    link.click();
    await page.flush();
  };
  page.card = () => page.node('report-findings').textContent;
  return page;
}

describe('Feature: every list of findings shows the newest shared decision', () => {
  it('Scenario: Given a decided finding, when the page opens and a colleague decides again, then its row says what, who and when, the other row nothing, and nothing is read while nothing changed', async () => {
    const page = await acmePage();
    assert.deepEqual(page.cells(), [
      'TRUE POSITIVE',
      `TRUE POSITIVEDecided: TRUE POSITIVE@alice, ${WHEN}`,
    ]);
    const { decided } = page.live;
    const reads = () => asked(page, '/api/organization/decisions?').length;
    const before = reads();
    await page.again();
    assert.equal(reads(), before);
    const row = page.node('findings-rows').children[1];
    const by = { githubId: 1, login: 'octocat' };
    decided.decisions.push(decision(5, { disposition: 'FALSE POSITIVE', by }));
    decided.change = 2;
    await page.again();
    assert.match(page.cells()[1], /Decided: FALSE POSITIVE@octocat, /);
    assert.ok(page.node('findings-rows').children[1] === row, 'the row stays where it is');
  });

  it('Scenario: Given a row that says something else than what was decided, when it is shown, then no decision is on it', async () => {
    const page = await acmePage({
      findings: [finding(THEIRS, { id: 'CR-1', position: 0, fingerprint: 'other' })],
    });
    assert.deepEqual(page.cells(), ['TRUE POSITIVE']);
  });

  it('Scenario: Given a report in the reader, when it is opened, then each finding shows its decision and the whole history, newest first, as text; a decision that comes meanwhile is added', async () => {
    const page = await acmePage({
      decisions: [decision(4), decision(6, { disposition: 'REMEDIATED', safeBehavior: HOSTILE })],
    });
    await page.openTheirs();
    assert.match(page.card(), new RegExp(`Decided: REMEDIATED · @alice, .* · 2 decisions`));
    const entries = descendants(
      page.node('report-findings'),
      item => item.className === 'decision-entry',
    );
    assert.deepEqual(
      entries.map(item => /Reason \d/.exec(item.textContent)[0]),
      ['Reason 6', 'Reason 4'],
    );
    assert.ok(entries[0].textContent.includes(`Verified safe behavior: ${HOSTILE}`));
    assert.equal(
      descendants(page.node('report-findings'), item => item.localName === 'img').length,
      0,
    );
    const { decided } = page.live;
    decided.decisions = [...decided.decisions, decision(7)];
    decided.change = 2;
    await page.again();
    assert.match(page.card(), /Decided: TRUE POSITIVE .* 3 decisions/);
  });

  it('Scenario: Given a library that cannot keep decisions, or one that cannot be reached, when the page is shown, then it says so', async () => {
    const outdated = 'The library of Acme cannot keep shared decisions yet.';
    const note = page => page.node('findings-decisions-note');
    const page = await acmePage({ decisions: [] });
    assert.equal(note(page).textContent, '');
    Object.assign(page.live.decided, { more: { available: false, notice: outdated }, change: 2 });
    await page.again();
    assert.equal(note(page).textContent, outdated);

    const other = await acmePage();
    other.live.decided.down = { error: 'Needs a connection: Acme …', code: 'needs_connection' };
    await other.again();
    assert.equal(
      note(other).textContent,
      `The decisions of Acme as of ${WHEN}. Newer ones cannot be read right now.`,
    );
    assert.match(other.cells()[1], /Decided: TRUE POSITIVE/, 'the last known one stays');
    other.live.decided.down = null;
    await other.again();
    assert.equal(note(other).hidden, true);
  });

  it('Scenario: Given no organization open, when the page is shown, then no decision is asked for', async () => {
    const page = await acmePage({ organization: null, active: false, answer: {} });
    await page.again();
    assert.equal(asked(page, '/api/organization/').length, 0);
    assert.deepEqual(page.cells(), ['TRUE POSITIVE', 'TRUE POSITIVE']);
  });
});

describe('Feature: Evidence & paths records decisions for everyone', () => {
  /** The page over an overview whose finding has the decision d4 of Alice, when shared. */
  async function evidencePage({ shared = true } = {}) {
    const event = { id: 'd4', at: AT, by: { login: 'alice' }, evidenceIds: [], safeBehavior: '' };
    const item = {
      ...{ id: 'fi_1', title: 'Fixture', severity: 'HIGH', disposition: 'TRUE POSITIVE' },
      provenance: {
        repo: { id: '/r', name: 'r' },
        branch: 'main',
        commit: 'c',
        contentDigest: 'd',
      },
      evidence: [],
      reviewHistory: shared
        ? [{ ...event, disposition: 'TRUE POSITIVE', reason: 'Seen.', basis: [] }]
        : [],
    };
    const known = { organization: HERE(ACME), available: true, current: true, change: 4, at: AT };
    const overview = {
      ...{ summary: { findings: 1 }, repositories: [], composites: [], trends: [] },
      ...{ findings: [item], revisionFindings: [item], ...(shared ? { decisions: known } : {}) },
    };
    const document = createDocument({ ids: idsFromIndexHtml(), readyState: 'loading' });
    document.nodes.get('view-metrics').hidden = true;
    const sent = [];
    loadPublicScript('finding-intelligence.js', {
      ...{ document, window: {}, CustomEvent: DetailEvent, setTimeout, URL, Blob },
      fetch: async (url, options) => {
        sent.push({ url, body: options.body && JSON.parse(options.body) });
        return response(url.endsWith('/sync') ? { overview } : overview);
      },
    });
    document.dispatchEvent(new Event('DOMContentLoaded'));
    const session = { id: 's1', repoPath: '/r' };
    document.dispatchEvent(new DetailEvent('threatlint:context', { detail: { session } }));
    await settle();
    const $ = id => document.nodes.get(id);
    return { $, document, sent, known, overview };
  }

  for (const [what, shared, from] of [
    ['an organization', true, { fi_1: 'd4' }],
    ['no organization', false, undefined],
  ])
    it(`Scenario: Given ${what} open, when a decision is recorded, then it ${shared ? 'names the one it started from' : 'is sent as before'}`, async () => {
      const { $, sent } = await evidencePage({ shared });
      const text = $('intelligence-findings').textContent;
      assert.equal(text.includes(`TRUE POSITIVE by @alice, ${WHEN}`), shared);
      assert.equal($('intelligence-status').textContent.includes('everyone in Acme'), shared);
      const [form] = descendants($('intelligence-findings'), item => item.localName === 'form');
      descendants(form, item => item.type === 'checkbox')[0].checked = true;
      form.dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const { body } = sent.find(({ url }) => url.includes('/reviews'));
      assert.deepEqual(body.from, from);
    });

  it('Scenario: Given a colleague’s decision while the page is open, when nothing is being written, then it is read; when a form is open, then what is typed stays and the page says so', async () => {
    const { $, document, sent } = await evidencePage();
    $('view-intelligence').hidden = false;
    const reads = () => sent.filter(({ url }) => url.includes('/overview')).length;
    const before = reads();
    document.dispatchEvent(new DetailEvent('threatlint:decisions'));
    await settle();
    assert.ok(reads() > before);
    const [form] = descendants($('intelligence-findings'), item => item.localName === 'form');
    form.parentNode.open = true;
    const now = reads();
    document.dispatchEvent(new DetailEvent('threatlint:decisions'));
    await settle();
    assert.equal(reads(), now);
    assert.match($('intelligence-status').textContent, /^A decision was recorded since/);
  });
});
