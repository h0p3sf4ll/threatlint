'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  descendants,
  idsFromIndexHtml,
  loadPublicScript,
  loadWithKernel,
  publicSource,
  response,
  settle,
} = require('./helpers/dom.cjs');
const { AVIT_INSTANCE, rowsFor } = require('./helpers/hostile-urls.cjs');

const INSTANCE = 'https://acme.service-now.com';
// The record link fpreview-run.js builds from the instance for AVIT0000001.
const TEMPLATE =
  `${INSTANCE}/nav_to.do?uri=sn_vul_app_vulnerable_item.do` +
  '%3Fsysparm_query%3Dnumber%3DAVIT0000001';
const HOSTILE = '<img src=x onerror=alert(1)>';

// A copy of the helper in the sibling invariants files; shared helpers are not edited here.
async function until(predicate, turns = 50) {
  for (let turn = 0; turn < turns; turn++) {
    if (predicate()) return;
    await settle();
  }
  assert.fail('the expected state was never reached');
}

function runView(instance) {
  const document = createDocument();
  const root = document.createElement('main');
  const storage = createStorage();
  const window = new EventTarget();
  window.ThreatlintProfile = { sessionStorage: storage };
  loadWithKernel('fpreview-run.js', {
    document,
    window,
    URL,
    Event,
    CustomEvent: DetailEvent,
    sessionStorage: storage,
    localStorage: storage,
    setTimeout: action => {
      action();
      return 1;
    },
    clearTimeout() {},
    location: { hash: '' },
    console,
  });
  const run = window.ThreatlintFpRun.create(root, { getServiceNowInstance: () => instance });
  const cardOf = avit => descendants(root, element => element.id === `avit-${avit}`)[0];
  const idOf = avit => cardOf(avit).querySelector('.avit-id');
  return { run, cardOf, idOf };
}

describe('Feature: AVIT record links in the false-positive run view', () => {
  it('Scenario: Given an https instance when an AVIT is queued then it links to nav_to.do', () => {
    const view = runView(INSTANCE);
    view.run.start({ avits: ['AVIT0000001'], sctasks: [] });
    const link = view.idOf('AVIT0000001');
    assert.equal(link.tagName, 'A');
    assert.equal(
      link.href,
      `${INSTANCE}/nav_to.do?uri=sn_vul_app_vulnerable_item.do` +
        '%3Fsysparm_query%3Dnumber%3DAVIT0000001',
    );
    assert.equal(link.target, '_blank');
    assert.equal(link.rel, 'noopener noreferrer');
    assert.equal(link.textContent, 'AVIT0000001');
  });

  it('Scenario: Given an AVIT number with query characters when linked then it is encoded', () => {
    const view = runView(INSTANCE);
    const avit = 'AVIT1&sysparm_x=1#y';
    view.run.start({ avits: [avit], sctasks: [] });
    const url = new URL(view.idOf(avit).href);
    assert.deepEqual([...url.searchParams.keys()], ['uri']);
    assert.equal(url.hash, '');
    assert.equal(
      url.searchParams.get('uri'),
      'sn_vul_app_vulnerable_item.do?sysparm_query=number=AVIT1&sysparm_x=1#y',
    );
  });

  const refusedInstances = [
    '',
    'http://acme.service-now.com',
    'https://user:secret@acme.service-now.com',
    'https://user@acme.service-now.com',
    'javascript:alert(1)',
    'not a url',
  ];
  for (const instance of refusedInstances) {
    it(
      `Scenario: Given the instance ${JSON.stringify(instance)} when an AVIT is queued ` +
        'then no link is offered',
      () => {
        const view = runView(instance);
        view.run.start({ avits: ['AVIT0000001'], sctasks: [] });
        assert.equal(view.idOf('AVIT0000001').tagName, 'SPAN');
        assert.equal(view.cardOf('AVIT0000001').querySelectorAll('a').length, 0);
      },
    );
  }

  const refusedRecords = [
    'javascript:alert(1)//nav_to.do',
    'data:text/html,nav_to.do',
    'http://acme.service-now.com/nav_to.do?uri=x',
    'https://user:secret@acme.service-now.com/nav_to.do?uri=x',
    'https://acme.service-now.com/nav_to.do/extra',
    'https://acme.service-now.com/sn_vul_app_vulnerable_item.do?sys_id=1',
    '/nav_to.do?uri=x',
  ];
  for (const url of refusedRecords) {
    it(
      `Scenario: Given the record URL ${JSON.stringify(url)} and no instance when an item ` +
        'event arrives then no link is offered',
      () => {
        const view = runView('');
        view.run.start({ avits: ['AVIT0000001'], sctasks: [] });
        view.run.handle({ type: 'avit_item', avit: 'AVIT0000001', stage: 'triage', url });
        assert.equal(view.idOf('AVIT0000001').tagName, 'SPAN');
      },
    );
  }

  it(
    'Scenario: Given a relative record URL and an instance when linked then it resolves ' +
      'against the instance',
    () => {
      const view = runView(INSTANCE);
      view.run.start({ avits: ['AVIT0000001'], sctasks: [] });
      view.run.handle({
        type: 'avit_item',
        avit: 'AVIT0000001',
        stage: 'triage',
        url: '/nav_to.do?uri=sn_vul_app_vulnerable_item.do%3Fsys_id%3Dabc',
      });
      assert.equal(
        view.idOf('AVIT0000001').href,
        `${INSTANCE}/nav_to.do?uri=sn_vul_app_vulnerable_item.do%3Fsys_id%3Dabc`,
      );
    },
  );

  // The host of an absolute record URL is not compared with the configured instance today.
  it(
    'Scenario: Given an absolute https record URL on another host when linked then it is ' +
      'accepted',
    () => {
      const view = runView(INSTANCE);
      view.run.start({ avits: ['AVIT0000001'], sctasks: [] });
      view.run.handle({
        type: 'avit_item',
        avit: 'AVIT0000001',
        stage: 'triage',
        url: 'https://other-host.example/nav_to.do?uri=x',
      });
      assert.equal(view.idOf('AVIT0000001').href, 'https://other-host.example/nav_to.do?uri=x');
      assert.equal(view.idOf('AVIT0000001').rel, 'noopener noreferrer');
    },
  );

  // A relative record URL must stay on the instance: a protocol-relative or slash-backslash one,
  // in any spelling the URL parser reads as a host, is refused. Absolute URLs keep the rule above.
  it(
    'Scenario: Given every row of the hostile-URL table as the record URL of an item event ' +
      'with the instance set, when linked, then the AVIT links to exactly the href the avit ' +
      'column holds, and stays plain text where the column refuses',
    () => {
      for (const row of rowsFor('avit')) {
        const view = runView(AVIT_INSTANCE);
        view.run.start({ avits: ['AVIT0000001'], sctasks: [] });
        view.run.handle({
          type: 'avit_item',
          avit: 'AVIT0000001',
          stage: 'triage',
          url: row.value,
        });
        const id = view.idOf('AVIT0000001');
        if (!row.avit) {
          // A refused record URL keeps the link the instance already gave the card.
          assert.equal(id.getAttribute('href'), TEMPLATE, row.name);
          continue;
        }
        assert.equal(id.tagName, 'A', row.name);
        assert.equal(id.getAttribute('href'), row.avit, row.name);
        assert.equal(id.rel, 'noopener noreferrer', row.name);
      }
    },
  );

  // The fix pull request link parses its URL with no base, so a relative value never resolves.
  it(
    'Scenario: Given every string row of the hostile-URL table that is not itself an absolute ' +
      'URL as the fix pull request URL of an item, when it is rendered, then no link is built',
    () => {
      const relative = rowsFor('avit').filter(row => {
        if (typeof row.value !== 'string') return false;
        try {
          new URL(row.value);
          return false;
        } catch {
          return true;
        }
      });
      assert.ok(relative.length >= 10, 'the table holds relative spellings');
      for (const row of relative) {
        const view = runView(AVIT_INSTANCE);
        view.run.start({ avits: ['AVIT0000001'], sctasks: [] });
        view.run.handle({
          type: 'avit_item',
          avit: 'AVIT0000001',
          stage: 'fix-pr',
          target: { scm: 'github', web_url: 'https://github.com/acme/app' },
          pullRequest: { status: 'created', url: row.value },
        });
        const actions = view.cardOf('AVIT0000001').querySelector('.avit-actions');
        assert.equal(actions.querySelector('a'), null, row.name);
      }
      const view = runView(AVIT_INSTANCE);
      view.run.start({ avits: ['AVIT0000001'], sctasks: [] });
      view.run.handle({
        type: 'avit_item',
        avit: 'AVIT0000001',
        stage: 'fix-pr',
        target: { scm: 'github', web_url: 'https://github.com/acme/app' },
        pullRequest: { status: 'created', url: 'https://github.com/acme/app/pull/7' },
      });
      const link = view.cardOf('AVIT0000001').querySelector('.avit-actions a');
      assert.equal(link.href, 'https://github.com/acme/app/pull/7', 'the control builds a link');
    },
  );
});

function intelligence(fetch) {
  const document = createDocument({ ids: idsFromIndexHtml(), readyState: 'loading' });
  document.nodes.get('view-metrics').hidden = true;
  const window = { ThreatlintProfile: { ready: Promise.resolve(), fetch } };
  const globals = { document, fetch, window, CustomEvent: DetailEvent, setTimeout, URL, Blob };
  loadPublicScript('finding-intelligence.js', globals);
  document.dispatchEvent(new Event('DOMContentLoaded'));
  const session = id =>
    document.dispatchEvent(
      new DetailEvent('threatlint:context', {
        detail: { session: id ? { id, repoPath: `/repos/${id}` } : null },
      }),
    );
  return { nodes: document.nodes, session };
}

function overview() {
  const finding = {
    id: 'fi_fixture',
    title: 'Fixture finding',
    severity: 'MEDIUM',
    disposition: 'TRUE POSITIVE',
    reportedDisposition: 'OPEN',
    evidence: [],
    reviewHistory: [],
    provenance: {
      repo: { id: '/repos/fixture', name: 'fixture' },
      branch: 'main',
      commit: 'abc123',
      contentDigest: 'digest',
    },
  };
  return {
    summary: {
      findings: 1,
      open: 1,
      high: 0,
      critical: 0,
      verifiedRemediated: 0,
      openRiskPoints: 3,
    },
    findings: [finding],
    revisionFindings: [finding],
    repositories: [],
    composites: [],
    trends: [],
  };
}

async function openBulkResolution() {
  const calls = [];
  const app = intelligence(async (url, options = {}) => {
    calls.push({ url, body: options.body ? JSON.parse(options.body) : undefined });
    return response(url.endsWith('/sync') ? { overview: overview() } : {});
  });
  app.session('fixture');
  await until(() => app.nodes.get('intelligence-findings').children.length > 0);
  const resolveButton = app.nodes.get('intelligence-resolve-selected');
  const disabledBefore = resolveButton.disabled;
  const checkbox = descendants(
    app.nodes.get('intelligence-findings'),
    element => element.getAttribute('aria-label') === 'Select Fixture finding for resolution',
  )[0];
  checkbox.checked = true;
  checkbox.dispatchEvent(new Event('change'));
  resolveButton.click();
  const form = app.nodes.get('intelligence-bulk-review').querySelector('form');
  const fields = descendants(form, element => ['INPUT', 'TEXTAREA'].includes(element.tagName));
  for (const input of fields) input.value = 'Verified by the regression test.';
  const attest = fields.find(input => input.type === 'checkbox');
  const resolves = () => calls.filter(call => call.url.includes('/findings/resolve'));
  return { app, calls, form, attest, resolves, disabledBefore };
}

describe('Feature: bulk resolution needs an attestation and the active workspace', () => {
  it('Scenario: Given nothing selected when the view loads then bulk resolution is disabled', async () => {
    const bulk = await openBulkResolution();
    assert.equal(bulk.disabledBefore, true);
  });

  it('Scenario: Given the attestation unchecked when submitted then nothing is sent', async () => {
    const bulk = await openBulkResolution();
    bulk.form.dispatchEvent(new Event('submit', { cancelable: true }));
    await settle(3);
    assert.equal(bulk.resolves().length, 0);
  });

  it(
    'Scenario: Given the attestation checked when submitted then the active session and ' +
      'explicit confirmation are sent',
    async () => {
      const bulk = await openBulkResolution();
      bulk.attest.checked = true;
      bulk.form.dispatchEvent(new Event('submit', { cancelable: true }));
      await until(() => bulk.resolves().length === 1);
      const [resolve] = bulk.resolves();
      assert.equal(resolve.url, '/api/intelligence/findings/resolve');
      assert.deepEqual(resolve.body.findingIds, ['fi_fixture']);
      assert.equal(resolve.body.confirm, true);
      assert.equal(resolve.body.sessionId, 'fixture');
    },
  );

  it(
    'Scenario: Given the workspace changed after the form opened when submitted then ' +
      'nothing is sent',
    async () => {
      const bulk = await openBulkResolution();
      bulk.attest.checked = true;
      bulk.app.session('another-workspace');
      bulk.form.dispatchEvent(new Event('submit', { cancelable: true }));
      await settle(5);
      assert.equal(bulk.resolves().length, 0);
    },
  );
});

class FormAwareElement extends FakeElement {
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

function metrics({ routes = {}, Element = FormAwareElement } = {}) {
  const calls = [];
  const document = createDocument({ autoCreate: true, Element });
  document.register('view-metrics').hidden = true;
  const source = document.register('metrics-source', 'select');
  const option = document.createElement('option');
  option.value = 'servicenow-avit';
  option.selected = true;
  source.append(option);
  let ready;
  const stored = new Map();
  const unscoped = {
    getItem() {
      throw new Error('Unscoped read');
    },
    setItem() {
      throw new Error('Unscoped write');
    },
  };
  const profile = {
    ready: new Promise(resolve => {
      ready = resolve;
    }),
    fetch: async (url, options = {}) => {
      calls.push({ url, options });
      if (routes[url]) return response(routes[url]);
      return response(url === '/api/help' ? { tooltips: {}, topics: [] } : {});
    },
    url: url => `${url}${url.includes('?') ? '&' : '?'}_profile=user-1`,
    storage: createStorage(stored),
  };
  const window = { ThreatlintProfile: profile, innerWidth: 1000 };
  loadWithKernel('insights.js', {
    document,
    window,
    fetch: () => {
      throw new Error('Unscoped transport must not be used');
    },
    localStorage: unscoped,
    CustomEvent: DetailEvent,
    Event,
    URL,
    URLSearchParams,
    AbortController,
    setTimeout,
    clearTimeout,
    console,
  });
  return { document, window, calls, ready: () => ready(), stored, source };
}

describe('Feature: Metrics requests and downloads stay on the signed-in profile', () => {
  it('Scenario: Given the profile is not ready when Metrics boots then no request is made', async () => {
    const page = metrics();
    await settle(3);
    assert.equal(page.calls.length, 0);
    page.ready();
    await until(() => page.calls.length > 0);
    assert.equal(page.calls[0].url, '/api/help');
  });

  it(
    'Scenario: Given a source is chosen when it changes then storage, preference and export ' +
      'link are profile-scoped',
    async () => {
      const page = metrics();
      page.ready();
      await until(() => page.calls.length > 0);
      page.source.dispatchEvent(new Event('change'));
      await until(() => page.calls.some(call => call.url === '/api/metrics/preferences'));
      assert.equal(page.stored.get('threatlint.metrics.sources.v1'), 'servicenow-avit');
      const preference = page.calls.find(call => call.url === '/api/metrics/preferences');
      assert.equal(preference.options.method, 'POST');
      assert.deepEqual(JSON.parse(preference.options.body), { sources: ['servicenow-avit'] });
      assert.equal(
        page.document.getElementById('metrics-export').href,
        '/api/metrics/export?source=servicenow-avit&_profile=user-1',
      );
    },
  );
});

class HelpAwareElement extends FormAwareElement {
  getBoundingClientRect() {
    return { left: 0, top: 0, right: 20, bottom: 20, width: 20, height: 20 };
  }
}

const HOSTILE_METRICS = {
  '/api/help': {
    tooltips: { severity: HOSTILE },
    videos: [{ id: 'v1', title: HOSTILE, available: false }],
    topics: [
      {
        id: 't1',
        title: HOSTILE,
        minutes: 1,
        video: 'v1',
        steps: [`Run \`${HOSTILE}\` then ${HOSTILE}`],
      },
    ],
  },
  '/api/dashboards': [
    {
      id: 'default',
      name: HOSTILE,
      widgets: [{ id: 'w1', title: HOSTILE, chart: 'kpi', metric: 'findings', size: 1 }],
    },
  ],
  '/api/trackers': {
    trackers: [
      { id: 'jira', label: HOSTILE, available: true, connected: true, count: 1 },
      { id: 'other', label: HOSTILE, description: HOSTILE, available: false },
    ],
  },
};

async function hostileMetrics() {
  const page = metrics({ routes: HOSTILE_METRICS, Element: HelpAwareElement });
  const anchor = page.document.createElement('span');
  anchor.dataset.tip = 'severity';
  page.document.body.append(anchor);
  page.window.ThreatlintCharts = { render() {}, table() {} };
  page.ready();
  await until(() => page.document.getElementById('help-topics').children.length > 0);
  page.document.dispatchEvent(new DetailEvent('threatlint:view', { detail: { view: 'metrics' } }));
  await until(
    () =>
      page.document.getElementById('dashboard-grid').children.length > 0 &&
      page.document.getElementById('metrics-tracker-cards').children.length > 0,
  );
  return { page, anchor, $: id => page.document.getElementById(id) };
}

const noMarkup = root => descendants(root, element => element.tagName === 'IMG').length === 0;

describe('Feature: Metrics, Learn and help render server text as text', () => {
  it(
    'Scenario: Given hostile help content when Learn renders then titles, steps and ' +
      'glossary are text',
    async () => {
      const { $ } = await hostileMetrics();
      const topic = $('help-topics').querySelector('h3');
      assert.equal(topic.textContent, HOSTILE);
      const step = $('help-topics').querySelector('li');
      assert.equal(step.querySelector('code').textContent, HOSTILE);
      assert.equal(step.textContent, `Run ${HOSTILE} then ${HOSTILE}`);
      assert.equal($('video-grid').querySelector('strong').textContent, HOSTILE);
      assert.equal($('help-glossary').querySelectorAll('dd')[0].textContent, HOSTILE);
      for (const id of ['help-topics', 'video-grid', 'help-glossary']) {
        assert.equal(noMarkup($(id)), true, id);
      }
    },
  );

  it('Scenario: Given a hostile tooltip when its help popover opens then it is text', async () => {
    const { $, anchor } = await hostileMetrics();
    const trigger = anchor.querySelector('.tip-trigger');
    assert.equal(trigger.getAttribute('aria-label'), `Help: ${HOSTILE}`);
    trigger.dispatchEvent(new Event('focus'));
    assert.equal($('tip-popover').hidden, false);
    assert.equal($('tip-popover').textContent, HOSTILE);
    assert.equal($('tip-popover').children.length, 0);
  });

  it(
    'Scenario: Given hostile dashboard and tracker names when Metrics renders then they are ' +
      'text',
    async () => {
      const { $ } = await hostileMetrics();
      assert.equal($('dashboard-select').children[0].textContent, HOSTILE);
      assert.equal($('dashboard-grid').querySelector('h3').textContent, HOSTILE);
      assert.equal($('metrics-tracker-cards').querySelector('h3').textContent, HOSTILE);
      const other = $('metrics-other-tracker-list');
      assert.equal(other.querySelector('strong').textContent, HOSTILE);
      assert.equal(other.querySelector('span').textContent, HOSTILE);
      for (const id of ['dashboard-select', 'dashboard-grid', 'metrics-tracker-cards']) {
        assert.equal(noMarkup($(id)), true, id);
      }
    },
  );
});

// The class each dashboard widget gets from the size saved with it, by that size. The editor
// offers 1, 2 and 4; a widget without a size is medium.
const WIDGET_CLASSES = {
  1: 'panel dashboard-widget size-1 is-kpi',
  2: 'panel dashboard-widget size-2 is-kpi',
  4: 'panel dashboard-widget size-4 is-kpi',
  none: 'panel dashboard-widget size-2 is-kpi',
  // Any other saved size names no size class (size-3 had no rule, so it looks the same).
  3: 'panel dashboard-widget is-kpi',
  '2 hidden': 'panel dashboard-widget is-kpi',
};

describe('Feature: a dashboard widget takes its class from its saved size', () => {
  it(
    'Scenario: Given a saved dashboard whose widgets carry each size of WIDGET_CLASSES, when ' +
      'Metrics renders it, then each widget has exactly the class the table holds',
    async () => {
      const sizes = Object.keys(WIDGET_CLASSES);
      const widgets = sizes.map(size => ({
        id: `w-${size}`,
        title: `widget ${size}`,
        chart: 'kpi',
        metric: 'findings',
        ...(size === 'none' ? {} : { size: /^\d$/.test(size) ? Number(size) : size }),
      }));
      const routes = { ...HOSTILE_METRICS, '/api/dashboards': [{ id: 'd', name: 'D', widgets }] };
      const page = metrics({ routes, Element: HelpAwareElement });
      page.window.ThreatlintCharts = { render() {}, table() {} };
      page.ready();
      await until(() => page.document.getElementById('help-topics').children.length > 0);
      page.document.dispatchEvent(
        new DetailEvent('threatlint:view', { detail: { view: 'metrics' } }),
      );
      const grid = page.document.getElementById('dashboard-grid');
      await until(() => grid.children.length === sizes.length);
      const classes = Object.fromEntries(
        grid.children.map(card => [card.querySelector('h3').textContent.slice(7), card.className]),
      );
      assert.deepEqual(classes, WIDGET_CLASSES);
    },
  );
});

class ChartElement extends FakeElement {
  getBoundingClientRect() {
    return { left: 0, top: 0, width: 520, height: 220 };
  }
}

function charts() {
  const document = createDocument({ Element: ChartElement });
  document.createElementNS = (namespace, tag) => {
    const element = document.createElement(tag);
    element.namespaceURI = namespace;
    return element;
  };
  const window = { innerWidth: 1000 };
  loadWithKernel('charts.js', { document, window, console });
  const tooltip = document.createElement('div');
  return { document, Charts: window.ThreatlintCharts, tooltip };
}

const CHART_DATA = {
  bar: {
    groupBy: 'rule',
    rows: [
      { key: HOSTILE, value: 3 },
      { key: 'b', value: 1 },
    ],
  },
  hbar: { groupBy: 'rule', rows: [{ key: HOSTILE, value: 3 }] },
  line: {
    rows: [
      { key: HOSTILE, value: 3 },
      { key: '2026-02-01', value: 1 },
    ],
  },
  donut: {
    groupBy: 'rule',
    rows: [
      { key: HOSTILE, value: 3 },
      { key: 'b', value: 1 },
    ],
  },
  table: { groupBy: HOSTILE, rows: [{ key: HOSTILE, value: 3 }] },
  heatmap: { rows: [HOSTILE], columns: ['HIGH'], cells: { [`${HOSTILE}\u0000HIGH`]: 7 } },
  kpi: { total: 4 },
};

describe('Feature: charts render untrusted labels as text without style attributes', () => {
  for (const [chart, data] of Object.entries(CHART_DATA)) {
    it(
      `Scenario: Given a hostile label when a ${chart} chart renders then no markup or style ` +
        'attribute appears',
      () => {
        const page = charts();
        const container = page.document.createElement('div');
        page.Charts.render(container, chart, data, { metric: 'findings', tooltip: page.tooltip });
        const rendered = descendants(container);
        assert.ok(rendered.length > 0);
        assert.equal(
          rendered.some(element => element.tagName === 'IMG'),
          false,
        );
        assert.equal(
          rendered.some(element => element.hasAttribute('style')),
          false,
        );
        if (['donut', 'table', 'heatmap'].includes(chart)) {
          assert.ok(container.textContent.includes(HOSTILE));
        }
      },
    );
  }

  it('Scenario: Given a focused bar when its tooltip shows then the label is text', () => {
    const page = charts();
    const container = page.document.createElement('div');
    page.Charts.render(container, 'bar', CHART_DATA.bar, {
      metric: 'findings',
      tooltip: page.tooltip,
    });
    const bar = container.querySelector('.chart-mark');
    bar.dispatchEvent(new Event('focus'));
    assert.equal(page.tooltip.hidden, false);
    assert.equal(page.tooltip.children[1].textContent, HOSTILE);
    assert.equal(page.tooltip.children[1].children.length, 0);
    assert.equal(page.tooltip.hasAttribute('style'), false);
    assert.equal(bar.getAttribute('aria-label'), `3, ${HOSTILE}`);
  });
});

describe('Feature: the unit scripts load deferred, same-origin and in dependency order', () => {
  const html = publicSource('index.html');
  const scripts = [...html.matchAll(/<script\b([^>]*)>/g)].map(match => ({
    src: /\ssrc="([^"]+)"/.exec(match[1])?.[1],
    deferred: /\sdefer\b/.test(match[1]),
  }));
  const position = name => scripts.findIndex(script => script.src === `/${name}`);
  const parts = [
    'management-access.js',
    'management-members.js',
    'management-organization.js',
    'management-connections.js',
    'management-integrations.js',
    'management-tickets.js',
    'management-pull-requests.js',
  ];
  const unit = [
    'fpreview-run.js',
    ...parts,
    'management.js',
    'charts.js',
    'insights.js',
    'sidekick.js',
    'finding-intelligence.js',
  ];

  it('Scenario: Given index.html when read then each unit script is a deferred local file', () => {
    for (const name of unit) {
      const script = scripts[position(name)];
      assert.ok(script, name);
      assert.equal(script.deferred, true, name);
    }
  });

  it('Scenario: Given index.html when read then profile and charts load before their users', () => {
    for (const name of unit) assert.ok(position('web-profile.js') < position(name), name);
    assert.ok(position('fpreview-run.js') < position('app.js'));
    assert.ok(position('charts.js') < position('insights.js'));
    assert.ok(position('charts.js') < position('sidekick.js'));
  });

  it('Scenario: Given index.html when read then the Management parts load, in order, right before management.js', () => {
    const at = position('management.js');
    assert.deepEqual(
      scripts.slice(at - parts.length, at).map(script => script.src),
      parts.map(name => `/${name}`),
    );
  });

  it('Scenario: Given the desktop build when packaged then every public script ships', () => {
    const manifest = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'),
    );
    const files = manifest.build.files;
    assert.ok(files.includes('public/**/*'));
    assert.equal(
      files.some(entry => entry.startsWith('!public')),
      false,
    );
  });
});
