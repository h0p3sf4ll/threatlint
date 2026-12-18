'use strict';

// Open pull request in the Issue inbox (management-pull-requests.js) and its handoff to a
// Finding triage review set with fix PRs on (app.js, threatlint:open-fix-prs).

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { integer } = require('../public/platform-controls.js');
const { DetailEvent, createDocument, loadWithKernel, plain, settle } = require('./helpers/dom.cjs');
const { loadManagementPage } = require('./helpers/management.cjs');
const { bootShell } = require('./helpers/shell-fixture.cjs');

const INSTANCE = 'https://acme.service-now.com';
const SNOW = {
  id: 'servicenow-avit',
  name: 'ServiceNow AVIT',
  kind: 'tracker',
  provider: 'servicenow-avit',
  credentialSource: 'servicenow-settings',
  pullOnly: true,
  enabled: true,
};
const JIRA = { id: 'jira', name: 'Jira', kind: 'tracker', provider: 'jira', enabled: true };
const GITHUB = { id: 'gh', name: 'GitHub', kind: 'scm', provider: 'github', enabled: true };
const avit = (number, extra = {}) => ({
  id: `snow:${number}`,
  connectionId: SNOW.id,
  provider: 'servicenow-avit',
  externalId: number,
  title: `Finding ${number}`,
  state: 'Open',
  url: `${INSTANCE}/nav_to.do?uri=${number}`,
  ...extra,
});
const FINDINGS = [
  avit('AVIT0000001'),
  avit('AVIT0000002'),
  avit('AVIT0000003', { state: 'Closed' }),
  avit('AVIT0000004', { disposition: 'FALSE POSITIVE' }),
  {
    id: 'jira:SEC-1',
    connectionId: JIRA.id,
    provider: 'jira',
    externalId: 'SEC-1',
    title: 'Jira issue',
    state: 'Open',
    url: 'https://example.atlassian.net/browse/SEC-1',
  },
];

async function inbox({
  connections = [SNOW, JIRA, GITHUB],
  findings = FINDINGS,
  permissions = { manageFindings: true, manageSettings: true, review: true },
  answer = true,
} = {}) {
  const document = createDocument({ autoCreate: true });
  const node = id => document.getElementById(id);
  const fetch = async url => {
    let payload;
    if (url === '/api/access') payload = { role: 'administrator', permissions };
    else if (url === '/api/management/findings') payload = { findings, connections };
    else throw new Error(`Unexpected fixture endpoint ${url}`);
    return { status: 200, ok: true, json: async () => payload };
  };
  const confirmations = [];
  const globals = {
    document,
    window: { ThreatlintProfile: { fetch, ready: new Promise(() => {}) } },
    fetch,
    URL,
    URLSearchParams,
    CustomEvent: DetailEvent,
    Event,
    location: { replace() {} },
    confirm: message => {
      confirmations.push(message);
      return answer;
    },
    console,
    setTimeout,
    clearTimeout,
  };
  loadManagementPage(globals);
  await settle();
  const { el, checkedHttpsUrl } = globals.window.ThreatlintKernel;
  const env = { ...globals, node: el, checkedHttpsUrl };
  const app = globals.window.ThreatlintManagement.createManagement(
    env,
    globals.window.ThreatlintManagement,
  );
  await app.loadAccess();
  await app.loadFindings();
  const handoffs = [];
  document.addEventListener('threatlint:open-fix-prs', event => handoffs.push(event.detail));
  const rows = () => node('management-findings').querySelectorAll('.management-finding');
  const rowFor = id => rows().find(row => row.textContent.includes(id));
  const checkbox = id => rowFor(id).querySelector('.management-pr-select');
  const openButton = id =>
    rowFor(id)
      .querySelectorAll('button')
      .find(b => b.textContent === 'Open pull request');
  return { app, node, handoffs, confirmations, rowFor, checkbox, openButton };
}

describe('Feature: the Issue inbox offers Open pull request for open AVITs when source control is connected', () => {
  it('Scenario: Given an enabled source control connection, when the inbox renders, then each open AVIT has a checkbox and Open pull request, and closed AVITs, false positives and Jira rows have neither', async () => {
    const f = await inbox();
    for (const id of ['AVIT0000001', 'AVIT0000002']) {
      assert.ok(f.checkbox(id), id);
      assert.equal(f.checkbox(id).type, 'checkbox');
      assert.equal(f.openButton(id).disabled, false, id);
    }
    for (const id of ['AVIT0000003', 'AVIT0000004', 'SEC-1']) {
      assert.equal(f.checkbox(id), null, id);
      assert.equal(f.openButton(id), undefined, id);
    }
    assert.equal(f.node('management-pr-selection').hidden, false);
    assert.equal(f.node('management-pr-open').disabled, true);
  });

  for (const [label, connections] of [
    ['no source control connection', [SNOW, JIRA]],
    ['only a disabled source control connection', [SNOW, JIRA, { ...GITHUB, enabled: false }]],
  ])
    it(`Scenario: Given ${label}, when the inbox renders, then no row offers a pull request and the selection bar stays hidden`, async () => {
      const f = await inbox({ connections });
      assert.equal(f.checkbox('AVIT0000001'), null);
      assert.equal(f.openButton('AVIT0000001'), undefined);
      assert.equal(f.node('management-pr-selection').hidden, true);
    });

  it('Scenario: Given a role that cannot run reviews, when the inbox renders, then the row controls are shown disabled and nothing can be opened', async () => {
    const f = await inbox({ permissions: { manageFindings: true, review: false } });
    assert.equal(f.checkbox('AVIT0000001').disabled, true);
    assert.equal(f.openButton('AVIT0000001').disabled, true);
    assert.equal(f.app.pullRequests.openPullRequests(['AVIT0000001']), false);
    assert.deepEqual(f.handoffs, []);
    assert.deepEqual(f.confirmations, []);
  });
});

describe('Feature: Open pull request hands AVITs to one review set after confirmation', () => {
  it('Scenario: Given an open AVIT, when Open pull request is confirmed, then one handoff names that AVIT and the confirmation says reviewers are assigned as in a review set', async () => {
    const f = await inbox();
    f.openButton('AVIT0000002').click();
    assert.deepEqual(plain(f.handoffs), [{ avits: ['AVIT0000002'] }]);
    assert.equal(f.confirmations.length, 1);
    assert.match(f.confirmations[0], /a pull request for AVIT0000002/);
    assert.match(f.confirmations[0], /code owners and the developers who last changed the code/);
    assert.match(f.confirmations[0], /closes proven false positives/);
  });

  it('Scenario: Given the confirmation is declined, when Open pull request is pressed, then nothing is handed off', async () => {
    const f = await inbox({ answer: false });
    f.openButton('AVIT0000001').click();
    assert.equal(f.confirmations.length, 1);
    assert.deepEqual(f.handoffs, []);
  });

  it('Scenario: Given two selected AVITs, when Open 2 pull requests is confirmed, then one handoff names both, in inbox order, and the selection clears', async () => {
    const f = await inbox();
    for (const id of ['AVIT0000001', 'AVIT0000002']) {
      f.checkbox(id).checked = true;
      f.checkbox(id).dispatchEvent(new Event('change'));
    }
    assert.equal(f.node('management-pr-selection-status').textContent, '2 AVITs selected.');
    assert.equal(f.node('management-pr-open').textContent, 'Open 2 pull requests');
    assert.equal(f.node('management-pr-open').disabled, false);
    f.node('management-pr-open').click();
    assert.deepEqual(plain(f.handoffs), [{ avits: ['AVIT0000001', 'AVIT0000002'] }]);
    assert.match(f.confirmations[0], /pull requests for 2 AVITs/);
    assert.equal(f.app.pullRequests.selected.size, 0);
    assert.equal(f.node('management-pr-open').disabled, true);
  });

  it('Scenario: Given Select all AVITs and then Clear selection, then every offered AVIT is selected and then none is', async () => {
    const f = await inbox();
    f.node('management-pr-select-all').click();
    assert.deepEqual([...f.app.pullRequests.selected], ['AVIT0000001', 'AVIT0000002']);
    assert.equal(f.checkbox('AVIT0000001').checked, true);
    assert.equal(f.node('management-pr-select-all').disabled, true);
    f.node('management-pr-clear').click();
    assert.equal(f.app.pullRequests.selected.size, 0);
    assert.equal(f.checkbox('AVIT0000002').checked, false);
  });

  it('Scenario: Given a selected AVIT that a filter hides, when the inbox redraws, then it leaves the selection', async () => {
    const f = await inbox();
    f.node('management-pr-select-all').click();
    f.node('management-search').value = 'AVIT0000001';
    f.app.renderFindings();
    assert.deepEqual([...f.app.pullRequests.selected], ['AVIT0000001']);
    assert.equal(f.node('management-pr-selection-status').textContent, '1 AVIT selected.');
  });
});

describe('Feature: the Workbench starts a review set with fix PRs on for the handed-off AVITs', () => {
  async function workbench(profile) {
    const f = await bootShell({
      seam: 'load',
      confirm: true,
      ...(profile ? { profile } : {}),
      preferences: { provider: 'lmstudio', models: { lmstudio: 'fixture-model' } },
      snowSaved: { instance: INSTANCE, clientId: 'fixture-client', hasSecret: true },
      beforeShell: window => {
        window.ThreatlintPlatformControls.integer = integer;
      },
    });
    loadWithKernel('fpreview-run.js', f.context);
    loadWithKernel('fpreview-pending.js', f.context);
    const app = f.workbench.createWorkbench(f.context);
    app.start();
    await f.flush();
    // A role that cannot review may open no runner socket: it then sends nothing at all.
    const socket = f.sockets[0];
    socket?.open();
    await f.flush();
    const runs = () =>
      f.sockets.flatMap(item => item.sent).filter(message => message.action === 'run_avit_batch');
    return { ...f, app, socket, runs };
  }

  it('Scenario: Given AVITs from the inbox with fix PRs turned off on the form, when they are handed off, then one run_avit_batch starts for exactly those AVITs with createFixPr true', async () => {
    const f = await workbench();
    f.node('fpreview-fix-pr').checked = false;
    f.node('fpreview-avits').value = 'AVIT0000009';
    f.emit('threatlint:open-fix-prs', {
      avits: ['AVIT0000001', 'AVIT0000002', 'AVIT0000001', 'not-an-avit', 42],
    });
    await f.flush();
    const runs = f.runs();
    assert.equal(runs.length, 1);
    assert.equal(runs[0].avits, 'AVIT0000001 AVIT0000002');
    assert.equal(runs[0].createFixPr, true);
    assert.equal(f.node('fpreview-fix-pr').checked, true);
  });

  it('Scenario: Given a handoff with no AVIT, then no review set starts', async () => {
    const f = await workbench();
    f.emit('threatlint:open-fix-prs', { avits: ['SEC-1'] });
    f.emit('threatlint:open-fix-prs', {});
    await f.flush();
    assert.deepEqual(f.runs(), []);
  });

  it('Scenario: Given a role that cannot run reviews, when AVITs are handed off, then no review set starts', async () => {
    const f = await workbench({ review: false });
    f.emit('threatlint:open-fix-prs', { avits: ['AVIT0000001'] });
    await f.flush();
    assert.deepEqual(f.runs(), []);
  });
});
