'use strict';

// Feature: the shared triage decisions on the pages that show a finding (web/public/
// organization-decisions.js with workbench-reports.js and finding-intelligence.js): the newest one, who
// made it and when, its history, and what changes by itself when a colleague decides. The server's
// answers are those of organization-decisions.test.cjs.

const vm = require('node:vm');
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
  plain,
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
  const row = { findingId: 'CR-1', fingerprint: 'f1' };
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
        findings: newest ? [{ ...row, position: 0, report: THEIRS.id, ...said, by, at }] : [],
      };
    },
    [`/api/organization/decisions/${THEIRS.id}`]: () => ({
      ...{ ...about(), report: THEIRS.id, version: 'v1', decisions: live.decisions },
      findings: live.decisions.length
        ? [{ ...row, positions: [0], decisions: live.decisions.map(({ id }) => id) }]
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
    // What is open stays open, and the keyboard stays where it is, also on what is drawn again.
    const cards = () => page.node('report-findings');
    const history = () => cards().querySelector('.decision-history');
    const summary = () => history().querySelector('summary');
    history().open = true;
    summary().focus();
    const told = [];
    page.document.addEventListener('threatlint:decisions', event => told.push(event.detail));
    const { decided } = page.live;
    decided.decisions = [...decided.decisions, decision(7)];
    decided.change = 2;
    await page.again();
    assert.match(page.card(), /Decided: TRUE POSITIVE .* 3 decisions/);
    assert.equal(history().open, true);
    assert.ok(page.document.activeElement === summary(), 'the focus is on its replacement');
    assert.deepEqual(plain(told), [{ reports: [THEIRS.id] }]);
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

  it('Scenario: Given the reader open as the sign-in ends, when time passes signed out and the same person signs in again, then nothing is asked meanwhile, and then the decisions are read and no refusal stays', async t => {
    const page = await acmePage();
    const { decided } = page.live;
    let state = 'signed_in';
    page.window.ThreatlintSharedLibrary = { status: () => ({ state }), api: async () => ({}) };
    let now = Date.now();
    t.mock.method(vm.runInContext('Date', page.context), 'now', () => now);
    /** How often the project's decisions are asked for when the window takes the focus an hour later. */
    const askedOnFocus = async () => {
      const before = asked(page, '/api/organization/').length;
      now += 3_600_000;
      page.window.dispatchEvent(new Event('focus'));
      await page.flush();
      return asked(page, '/api/organization/').length - before;
    };
    assert.equal(await askedOnFocus(), 1);
    // The library ended the sign-in, and the reader is the first to be refused.
    decided.down = { error: 'The open organization has changed. Load the page again.' };
    await page.openTheirs();
    assert.match(page.card(), /The open organization has changed/);
    state = 'signed_out';
    assert.equal(await askedOnFocus(), 0);
    decided.down = null;
    state = 'signed_in';
    page.document.dispatchEvent(new DetailEvent('threatlint:signed-in'));
    await page.flush();
    assert.doesNotMatch(page.card(), /The open organization has changed/);
    assert.match(page.card(), /Decided: TRUE POSITIVE/);
  });

  it('Scenario: Given no organization open, when the page is shown, then no decision is asked for', async () => {
    const page = await acmePage({ organization: null, active: false, answer: {} });
    await page.again();
    assert.equal(asked(page, '/api/organization/').length, 0);
    assert.deepEqual(page.cells(), ['TRUE POSITIVE', 'TRUE POSITIVE']);
  });
});

describe('Feature: Evidence & paths records decisions for everyone', () => {
  /**
   * The page over an overview whose finding has the decision d4 of Alice, when shared. more is what the
   * finding has besides, and answer the overview.
   */
  async function evidencePage({ shared = true, more = {}, answer = {} } = {}) {
    const event = { id: 'd4', at: AT, by: { login: 'alice' }, evidenceIds: [], safeBehavior: '' };
    const item = {
      ...{ id: 'fi_1', title: 'Fixture', severity: 'HIGH', disposition: 'TRUE POSITIVE' },
      provenance: {
        repo: { id: '/r', name: 'r' },
        branch: 'main',
        commit: 'c',
        contentDigest: 'd',
        sourceId: 'r1',
      },
      evidence: [],
      reviewHistory: shared
        ? [{ ...event, disposition: 'TRUE POSITIVE', reason: 'Seen.', basis: [] }]
        : [],
      ...more,
    };
    const other = { ...item, id: 'fi_2', title: 'Other', reviewHistory: [] };
    const known = { organization: HERE(ACME), available: true, current: true, change: 4, at: AT };
    const overview = {
      ...{ summary: { findings: 1 }, repositories: [], composites: [], trends: [] },
      ...{ findings: [item, other], revisionFindings: [item, other] },
      ...(shared ? { decisions: known } : {}),
      ...answer,
    };
    const document = createDocument({ ids: idsFromIndexHtml(), readyState: 'loading' });
    document.nodes.get('view-metrics').hidden = true;
    // The fake page is flat: the controls of these two forms are put where index.html has them.
    for (const [form, ...ids] of [
      ['chain-form', 'chain-title', 'chain-members', 'chain-links'],
      ['coaching-form', 'coaching-opt-in', 'coaching-findings'],
    ])
      document.nodes.get(form).append(...ids.map(id => document.nodes.get(id)));
    document.nodes.get('coaching-opt-in').type = 'checkbox';
    const sent = [];
    loadPublicScript('finding-intelligence.js', {
      ...{ document, window: {}, CustomEvent: DetailEvent, URL, Blob },
      setTimeout: run => setImmediate(run),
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
    const decided = async reports => {
      const before = reads();
      document.dispatchEvent(new DetailEvent('threatlint:decisions', { detail: { reports } }));
      await settle();
      return reads() - before;
    };
    assert.equal(await decided(null), 1);
    assert.equal(await decided(['r9', 'r1']), 1);
    assert.equal(await decided(['r9']), 0, 'of a report of another workspace');
    const [form] = descendants($('intelligence-findings'), item => item.localName === 'form');
    form.parentNode.open = true;
    assert.equal(await decided(null), 0);
    assert.match($('intelligence-status').textContent, /^A decision was recorded since/);
    const before = reads();
    form.parentNode.open = false;
    form.parentNode.dispatchEvent(new Event('toggle'));
    await settle();
    assert.equal(reads() - before, 1, 'it is read once the form is closed');
  });

  for (const [what, write, undo] of [
    [
      'the reason for a finding in a chain',
      $ => {
        const picks = descendants($('intelligence-findings'), item => item.type === 'checkbox');
        for (const pick of picks.filter(item => /chain/.test(item.parentNode.textContent))) {
          pick.checked = true;
          pick.dispatchEvent(new Event('change'));
        }
        const field = $('chain-members').querySelector('textarea');
        field.value = 'It opens the way.';
        return field;
      },
      field => Object.assign(field, { value: '' }),
    ],
    [
      'the title of a chain',
      $ => Object.assign($('chain-title'), { value: 'From search to export' }),
      field => Object.assign(field, { value: '' }),
    ],
    [
      'a choice in the coaching form',
      $ => Object.assign($('coaching-opt-in'), { checked: true }),
      field => Object.assign(field, { checked: false }),
    ],
    [
      'a form that has the keyboard',
      $ => {
        $('chain-title').focus();
        return $('chain-title');
      },
      field => field.blur(),
    ],
  ])
    it(`Scenario: Given ${what}, when a colleague decides, then it stays, and the decision is read once it is gone`, async () => {
      const { $, document, sent } = await evidencePage();
      $('view-intelligence').hidden = false;
      const field = write($);
      const held = field.type === 'checkbox' ? field.checked : field.value;
      const reads = () => sent.filter(({ url }) => url.includes('/overview')).length;
      const before = reads();
      document.dispatchEvent(
        new DetailEvent('threatlint:decisions', { detail: { reports: null } }),
      );
      await settle();
      assert.equal(reads(), before);
      assert.equal(field.type === 'checkbox' ? field.checked : field.value, held);
      field.dispatchEvent(new Event('input', { bubbles: true }));
      await settle();
      assert.equal(reads(), before, 'still there');
      undo(field);
      field.dispatchEvent(new Event('focusout', { bubbles: true }));
      await settle();
      assert.equal(reads(), before + 1);
    });

  it('Scenario: Given decisions that could not be read, when the page is shown, then it says what was known last or that nothing is, and counts nothing as open', async () => {
    const event = { id: 'd4', disposition: 'FALSE POSITIVE', by: { login: 'alice' }, at: AT };
    const unread = 'Needs a connection: Acme cannot be reached.';
    const more = { disposition: 'DECISION NOT READ', reviewHistory: [] };
    const counts = { findings: 1, decisionsUnread: 1, open: 0, openRiskPoints: 0 };
    for (const [lastKnown, at, said, note] of [
      [[event], AT, `Last known decision: FALSE POSITIVE by @alice, ${WHEN}`, `as of ${WHEN}`],
      [[], null, 'Decision not read', unread],
    ]) {
      const known = { organization: HERE(ACME), available: true, current: false, at, unread };
      const { $, sent } = await evidencePage({
        more: { ...more, decisionUnread: { lastKnown } },
        answer: { summary: counts, decisions: known, trends: [{ at: AT, ...counts }] },
      });
      assert.ok($('intelligence-findings').textContent.includes(said));
      assert.ok($('intelligence-status').textContent.includes(note));
      assert.match($('intelligence-summary').textContent, /^–Open findingsDecisions on 1 findings/);
      assert.match($('intelligence-trends').textContent, /Not known/);
      const [form] = descendants($('intelligence-findings'), item => item.localName === 'form');
      descendants(form, item => item.type === 'checkbox')[0].checked = true;
      form.dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const { body } = sent.find(({ url }) => url.includes('/reviews'));
      assert.deepEqual(body.from, { fi_1: lastKnown[0]?.id ?? null });
    }
  });

  it('Scenario: Given findings that look the same and are decided differently, when they are shown, then each decision has its own form, which names it', async () => {
    const event = { id: 'd4', at: AT, by: { login: 'alice' }, evidenceIds: [], safeBehavior: '' };
    const decided = { ...event, disposition: 'FALSE POSITIVE', reason: HOSTILE, basis: [] };
    const lookAlikes = [
      { places: 1, reviewHistory: [decided], evidence: [] },
      { places: 2, reviewHistory: [], evidence: [] },
    ];
    const { $, sent } = await evidencePage({ more: { reviewHistory: [], lookAlikes } });
    const [card] = $('intelligence-findings').children;
    for (const said of [
      'Findings that look the same are decided differently',
      `1 of 3 findings that look the same: FALSE POSITIVE by @alice, ${WHEN}`,
      '2 of 3 findings that look the same: not decided',
      HOSTILE,
    ])
      assert.ok(card.textContent.includes(said), said);
    assert.equal(descendants(card, item => item.localName === 'img').length, 0);
    const forms = descendants(card, item => item.localName === 'form');
    for (const form of forms) {
      descendants(form, item => item.type === 'checkbox')[0].checked = true;
      form.dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
    }
    assert.deepEqual(
      sent.filter(({ url }) => url.includes('/reviews')).map(({ body }) => body.from),
      [{ fi_1: 'd4' }, { fi_1: null }],
    );
    const [select] = descendants(card, item => item.type === 'checkbox');
    assert.equal(select.disabled, true, 'nobody resolves them together');
  });
});
