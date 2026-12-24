'use strict';

/**
 * Feature: the Metrics page while an organization is open (public/insights.js): it says whose numbers
 * these are and what is not yet available, names the organization in every request, follows a
 * colleague's change by the change numbers, and never shows a part of new numbers. With none open it
 * asks for and shows what it did before.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  loadWithKernel,
  response,
  settle,
} = require('./helpers/dom.cjs');

const ACME = Object.freeze({ id: 'org_acme', name: 'Acme', role: 'viewer' });
const MINUTE = 60_000;
const WIDGETS = ['One', 'Two'].map(title => ({ title, chart: 'kpi', metric: 'findings' }));

class PageElement extends FakeElement {
  get elements() {
    return { namedItem: name => this.querySelector(`[name="${name}"]`) };
  }
  get options() {
    return this.children.filter(child => child.tagName === 'OPTION');
  }
  get selectedOptions() {
    return this.options.filter(option => option.selected);
  }
}

/**
 * The page, loaded with organization open (null: none; undefined: a library without them, or one whose
 * status could not be read). setup(here) runs before the page does anything.
 */
async function metricsPage(organization, setup = () => {}) {
  const document = createDocument({ autoCreate: true, Element: PageElement });
  document.hidden = false;
  document.register('view-metrics').hidden = true;
  const own = document.createElement('section');
  own.setAttribute('data-own-metrics', '');
  document.body.append(own);
  const here = {
    document,
    own,
    calls: [],
    statusReads: 0,
    time: 1_000_000,
    /** What the server answers now. */
    change: 1,
    completeAt: undefined,
    down: null,
    ticks: [],
  };
  const answers = {
    '/api/help': () => ({ tooltips: {}, topics: [], videos: [] }),
    '/api/metrics/preferences': () => ({ sources: ['all'] }),
    '/api/metrics/schema': () => ({ charts: [], metrics: [], dimensions: [] }),
    '/api/dashboards': () => [{ id: 'default', name: 'Built in', builtIn: true, widgets: WIDGETS }],
    '/api/metrics/sources': () => ({ sources: [] }),
    '/api/trackers': () => ({ trackers: [] }),
    '/api/trackers/servicenow-avit/aggregate': () => ({ summary: null }),
    '/api/metrics/query': () => ({
      change: here.change,
      rows: [],
      ...(here.completeAt ? { completeAt: here.completeAt } : {}),
    }),
    '/api/organization/changes': () => ({ changes: { library: here.change } }),
  };
  const window = Object.assign(new EventTarget(), {
    innerWidth: 1000,
    ThreatlintCharts: {
      render: (body, _chart, data) => body.append(document.createTextNode(`at ${data.change}`)),
    },
    ThreatlintProfile: {
      ready: Promise.resolve(),
      sharedLibrary: organization === undefined ? null : { schema: '0004' },
      organization: organization ?? null,
      storage: createStorage(),
      fetch: async (url, options = {}) => {
        here.calls.push(url);
        const { pathname } = new URL(url, 'http://localhost');
        const refusal = here.down?.(pathname, here.calls.length);
        if (refusal) return response(refusal, { status: refusal.status });
        assert.ok(answers[pathname], `${options.method ?? 'GET'} ${url}`);
        return response(await answers[pathname](JSON.parse(options.body ?? '{}')));
      },
    },
    ThreatlintSharedLibrary: {
      api: async url => {
        assert.equal(url, '/api/shared-library');
        here.statusReads++;
      },
    },
  });
  Object.assign(here, { window, answers });
  setup(here);
  loadWithKernel('insights.js', {
    document,
    window,
    localStorage: createStorage(),
    CustomEvent: DetailEvent,
    Event,
    URL,
    URLSearchParams,
    AbortController,
    Date: class extends Date {
      static now = () => here.time;
    },
    setTimeout,
    clearTimeout,
    setInterval: (work, ms) => here.ticks.push({ work, ms }),
    console,
  });
  here.$ = id => document.getElementById(id);
  here.show = async () => {
    here.$('view-metrics').hidden = false;
    document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'metrics' } }));
    await settle(20);
  };
  here.shown = () =>
    here.$('dashboard-grid').children.map(card => card.textContent.match(/at \d+/)?.[0] ?? 'none');
  here.asked = name => here.calls.filter(url => url.startsWith(name)).length;
  here.minute = async () => {
    here.time += MINUTE;
    for (const { work } of here.ticks) work();
    await settle(20);
  };
  await settle(5);
  await here.show();
  return here;
}

const outage = { status: 503, code: 'needs_connection', error: 'Needs a connection: Acme …' };

describe('Feature: the page says whose numbers it shows', () => {
  it('Scenario: Given Acme open, when Metrics is shown, then it names Acme and what is not there yet, hides the person’s own parts, and names Acme in every request', async () => {
    const page = await metricsPage(ACME);
    const note = page.$('metrics-organization');
    assert.equal(note.hidden, false);
    assert.match(note.textContent, /^These are the numbers of Acme:/);
    assert.match(
      note.textContent,
      /Not yet available in Acme: findings synced from defect trackers, runtime scans, repository risk over time, and dashboards of your own/,
    );
    assert.equal(page.own.hidden, true);
    assert.deepEqual(page.shown(), ['at 1', 'at 1']);
    assert.equal(page.asked('/api/trackers/servicenow-avit/aggregate'), 0);
    const about = page.calls.filter(url => /metrics|dashboards|trackers|organization/.test(url));
    assert.ok(about.length > 5);
    for (const url of about) assert.match(url, /[?&]organization=org_acme$/);
    assert.equal(page.$('metrics-export').href, '/api/metrics/export?organization=org_acme');
  });

  it('Scenario: Given none open, or a library without organizations, when Metrics is shown, then everything is as before, and nothing is asked again and again', async () => {
    for (const [organization, suffix] of [
      [null, '?organization=none'],
      [undefined, ''],
    ]) {
      const page = await metricsPage(organization);
      assert.equal(page.$('metrics-organization').hidden, true);
      assert.equal(page.own.hidden, false);
      assert.deepEqual(page.shown(), ['at 1', 'at 1']);
      assert.ok(page.calls.includes(`/api/trackers/servicenow-avit/aggregate${suffix}`));
      assert.equal(page.$('metrics-export').href, `/api/metrics/export${suffix}`);
      assert.deepEqual(page.ticks, []);
      page.time += MINUTE;
      page.window.dispatchEvent(new Event('focus'));
      await settle(5);
      assert.equal(page.asked('/api/organization/changes'), 0);
    }
  });

  it('Scenario: Given no organization, and an AVIT summary that is hidden since ServiceNow is not connected, when Metrics is opened again and the trackers cannot be read, then it stays hidden', async () => {
    for (const organization of [null, undefined]) {
      const page = await metricsPage(organization, here => {
        here.own.className = 'avit-aggregate';
        here.answers['/api/trackers'] = () => ({
          trackers: [{ id: 'servicenow-avit', label: 'AVR', available: true, connected: false }],
        });
      });
      assert.equal(page.own.hidden, true);
      page.down = name => (name === '/api/metrics/sources' ? { status: 500, error: 'x' } : null);
      await page.show();
      assert.equal(page.own.hidden, true);
    }
  });

  it('Scenario: Given a page whose read of the status failed, when the server answers with Acme’s numbers, then none is shown, and the status is read again', async () => {
    const page = await metricsPage(undefined, here => {
      here.answers['/api/metrics/query'] = () => ({ organization: ACME, change: 1, rows: [] });
    });
    assert.deepEqual(page.shown(), ['none', 'none']);
    for (const card of page.$('dashboard-grid').children)
      assert.match(card.textContent, /The open organization has changed\. Load the page again\./);
    assert.ok(page.statusReads > 0);
  });

  it('Scenario: Given the list of sources cannot be read, when Metrics is shown, then the export already names what the page shows', async () => {
    for (const [organization, named] of [
      [ACME, 'org_acme'],
      [null, 'none'],
    ]) {
      const page = await metricsPage(organization, here => {
        here.down = name => (name === '/api/metrics/sources' ? outage : null);
      });
      assert.equal(page.$('metrics-export').href, `/api/metrics/export?organization=${named}`);
    }
  });

  it('Scenario: Given every part of the page that is the person’s own, when index.html is read, then it is marked as such', () => {
    const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8');
    const marked = [...html.matchAll(/<[^>]*data-own-metrics[^>]*>[^<]*/g)].map(([tag]) => tag);
    for (const part of [
      'Build dashboards for your team',
      'How to build dashboards',
      'Tracker findings reflect',
      'repository-progress-title',
      'developer-coaching',
      'metrics-actions',
      'avit-aggregate-title',
      'metrics-connections-title',
    ])
      assert.equal(marked.filter(tag => tag.includes(part)).length, 1, part);
  });
});

describe('Feature: the page follows what colleagues change', () => {
  it('Scenario: Given the page is looked at, when a minute passes, then it asks for the change numbers, and reads the numbers again only when the library’s is another', async () => {
    const page = await metricsPage(ACME);
    assert.deepEqual(
      page.ticks.map(({ ms }) => ms),
      [MINUTE],
    );
    const queries = page.asked('/api/metrics/query');
    await page.minute();
    assert.equal(page.asked('/api/organization/changes'), 1);
    assert.equal(page.asked('/api/metrics/query'), queries);
    page.change = 2;
    await page.minute();
    assert.deepEqual(page.shown(), ['at 2', 'at 2']);
    assert.equal(page.asked('/api/metrics/query'), queries + WIDGETS.length);
    // Shown again, it does not look after it twice.
    await page.show();
    assert.equal(page.ticks.length, 1);
  });

  it('Scenario: Given a saved choice of a source that Acme does not have, and no connection at first, when it is back, then the choice is corrected and the numbers are shown', async () => {
    let online = false;
    const page = await metricsPage(ACME, here => {
      const { answers } = here;
      const chosen = [];
      answers['/api/metrics/preferences'] = () => ({ sources: ['github'] });
      answers['/api/metrics/sources'] = () => ({
        sources: [{ id: 'all' }, { id: 'report' }, { id: 'github', available: false }],
      });
      const query = answers['/api/metrics/query'];
      answers['/api/metrics/query'] = body => {
        chosen.push(body.filters.source);
        return query();
      };
      here.chosen = chosen;
      here.down = name =>
        !online && name !== '/api/metrics/preferences' && !/schema|dashboards|help/.test(name)
          ? outage
          : null;
    });
    assert.deepEqual(page.shown(), ['none', 'none']);
    online = true;
    await page.minute();
    assert.deepEqual(page.shown(), ['at 1', 'at 1']);
    assert.deepEqual(page.chosen, [undefined, undefined], 'all sources');
    const lists = page.asked('/api/metrics/sources');
    await page.minute();
    assert.equal(page.asked('/api/metrics/sources'), lists, 'read once is enough');
  });

  it('Scenario: Given widgets that were counted at different states, when they are shown, then the oldest one counts: its time is told, and the next minute reads all again', async () => {
    const page = await metricsPage(ACME);
    const answers = [
      { change: 1, rows: [], completeAt: 700_000 },
      { change: 2, rows: [], completeAt: 500_000 },
    ];
    const query = page.answers['/api/metrics/query'];
    page.answers['/api/metrics/query'] = () => answers.shift() ?? query();
    await page.show();
    assert.deepEqual(page.shown(), ['at 1', 'at 2']);
    assert.ok(
      page.$('metrics-as-of').textContent.includes(new Date(500_000).toLocaleString()),
      page.$('metrics-as-of').textContent,
    );
    page.change = 2;
    await page.minute();
    assert.deepEqual(page.shown(), ['at 2', 'at 2']);
    assert.equal(page.$('metrics-as-of').hidden, true);
  });

  it('Scenario: Given the page reads new numbers by itself, when the person chooses another range meanwhile, then what they chose stays', async () => {
    const page = await metricsPage(ACME);
    const held = [];
    page.change = 2;
    page.answers['/api/metrics/query'] = () => new Promise(resolve => held.push(resolve));
    await page.minute();
    assert.equal(held.length, WIDGETS.length);
    page.answers['/api/metrics/query'] = () => ({ change: 3, rows: [] });
    page.$('metrics-range').dispatchEvent(new Event('change'));
    await settle(20);
    assert.deepEqual(page.shown(), ['at 3', 'at 3']);
    for (const answer of held) answer({ change: 2, rows: [] });
    await settle(20);
    assert.deepEqual(page.shown(), ['at 3', 'at 3']);
  });

  it('Scenario: Given the window gets the focus, when that happens again within seconds, then it asks once', async () => {
    const page = await metricsPage(ACME);
    page.change = 2;
    for (const wait of [0, 1000, 60_000]) {
      page.time += wait;
      page.window.dispatchEvent(new Event('focus'));
      await settle(20);
    }
    assert.equal(page.asked('/api/organization/changes'), 2);
    assert.deepEqual(page.shown(), ['at 2', 'at 2']);
  });

  it('Scenario: Given a hidden window, or another view, when a minute passes, then nothing is asked', async () => {
    const page = await metricsPage(ACME);
    page.document.hidden = true;
    await page.minute();
    page.document.hidden = false;
    page.$('view-metrics').hidden = true;
    await page.minute();
    assert.equal(page.asked('/api/organization/changes'), 0);
  });

  it('Scenario: Given new numbers of which one cannot be read, when the page follows, then what it shows stays whole, and the next minute tries again', async () => {
    const page = await metricsPage(ACME);
    page.change = 2;
    let failed = false;
    page.down = name => {
      if (name !== '/api/metrics/query' || failed) return null;
      failed = true;
      return outage;
    };
    await page.minute();
    assert.equal(failed, true);
    assert.deepEqual(page.shown(), ['at 1', 'at 1']);
    await page.minute();
    assert.deepEqual(page.shown(), ['at 2', 'at 2']);
  });

  it('Scenario: Given the connection goes and comes back, when the page asks, then it says from when its numbers are, and stops saying it', async () => {
    const page = await metricsPage(ACME);
    const note = page.$('metrics-as-of');
    assert.equal(note.hidden, true);
    page.down = name => (name === '/api/organization/changes' ? outage : null);
    await page.minute();
    assert.equal(note.hidden, false);
    assert.equal(
      note.textContent,
      `These numbers of Acme were complete ${new Date(1_000_000).toLocaleString()}. Newer ones cannot be read right now; the page tries again every minute.`,
    );
    assert.deepEqual(page.shown(), ['at 1', 'at 1']);
    page.down = null;
    await page.minute();
    assert.equal(note.hidden, true);
  });

  it('Scenario: Given last complete numbers from the server, when they are shown, then their time is too, and they are read again as soon as the project answers', async () => {
    const page = await metricsPage(ACME);
    page.completeAt = 500_000;
    await page.show();
    const note = page.$('metrics-as-of');
    assert.match(note.textContent, /^These numbers of Acme were complete/);
    assert.ok(note.textContent.includes(new Date(500_000).toLocaleString()));
    page.completeAt = undefined;
    await page.minute();
    assert.equal(note.hidden, true);
  });

  it('Scenario: Given numbers without the decisions, when they are shown, then the page says so, and reads them again until they are there', async () => {
    const page = await metricsPage(ACME);
    const query = page.answers['/api/metrics/query'];
    page.answers['/api/metrics/query'] = () => ({
      ...query(),
      ...{ decisions: null, decisionsUnread: true },
    });
    await page.show();
    const note = page.$('metrics-as-of');
    assert.match(note.textContent, /^The decisions of Acme could not be read, so these numbers/);
    page.answers['/api/metrics/query'] = () => ({ ...query(), decisions: 4 });
    page.answers['/api/organization/changes'] = () => ({ changes: { library: 1, decisions: 4 } });
    await page.minute();
    assert.equal(note.hidden, true);
    const counted = page.asked('/api/metrics/query');
    await page.minute();
    assert.equal(page.asked('/api/metrics/query'), counted, 'and then only when something changed');
  });

  it('Scenario: Given nothing complete to show, when Metrics is opened without a connection, then every widget says what it needs, and no number is there', async () => {
    const page = await metricsPage(ACME);
    page.down = name => (name === '/api/metrics/query' ? outage : null);
    await page.show();
    for (const card of page.$('dashboard-grid').children)
      assert.match(card.textContent, /Needs a connection/);
    assert.equal(page.$('metrics-as-of').hidden, true);
    page.down = null;
    await page.minute();
    assert.deepEqual(page.shown(), ['at 1', 'at 1']);
  });

  it('Scenario: Given another window opened another organization, or the access is gone, when the page asks, then the status is read again, which loads the page again', async () => {
    for (const code of ['organization_changed', 'not_member']) {
      const page = await metricsPage(ACME);
      page.down = () => ({ status: 409, code, error: 'Load the page again.' });
      await page.minute();
      assert.equal(page.statusReads, 1, code);
      assert.equal(page.$('metrics-as-of').hidden, true, 'it is no outage');
    }
  });
});
