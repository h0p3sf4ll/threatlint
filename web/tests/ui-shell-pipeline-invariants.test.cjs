'use strict';

// Characterisation pins for the Workbench pipeline views (web/public/app.js): every path that
// changes the pipeline, and what it re-renders. A path either re-renders the pipeline, the
// presets and the agent cards together, or (moving a specialist up or down) only the pipeline and
// the presets. Paths that choose a new pipeline also clear the run statuses; removing or moving
// one keeps them. Each action publishes the shared context exactly once.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { plain } = require('./helpers/dom.cjs');
const { bootShell, buttonIn, reply } = require('./helpers/shell-fixture.cjs');

const SESSION = { id: 's1', repoPath: '/repos/alpha', reportCount: 0 };
const FP = 'appsec-fp-reviewer';
const PRESET_TITLES = {
  triage: 'Find signal in the noise',
  full: 'Security baseline',
  runtime: 'Explain a runtime scan',
};

const children = node => [...node.children];
/** [agent id, class] of each pipeline row. */
const pipeline = f =>
  children(f.node('pipeline-list')).map(li => [li.dataset.agentId, li.className]);
/** Titles of the selected workflow cards. */
const selectedPreset = f =>
  children(f.node('workflow-presets'))
    .filter(card => card.className.split(' ').includes('selected'))
    .map(card => card.querySelector('h3').textContent);
/** [agent label, add-button text, disabled] of each agent card. */
const agentCards = f =>
  children(f.node('agent-grid')).map(card => {
    const buttons = [...card.querySelectorAll('button')];
    const add = buttons.at(-1);
    return [card.querySelector('h3').textContent, add.textContent, add.disabled];
  });
const IN = '✓ In pipeline';
const ADD = '＋ Add to pipeline';
const cardsWith = inPipeline =>
  [
    'appsec-threat-modeler',
    'appsec-secrets-scanner',
    'appsec-dependency-auditor',
    'appsec-code-reviewer',
    FP,
    'appsec-runtime-reviewer',
  ].map(id => [id, inPipeline.includes(id) ? IN : ADD, false]);

/** A reviewer with an open workspace, a connected socket and a model chosen. */
async function bootPipeline(options = {}) {
  const f = await bootShell({
    sessions: [SESSION],
    lastSession: 's1',
    preferences: { provider: 'lmstudio', models: { lmstudio: 'fixture-model' } },
    ...options,
  });
  f.sockets[0].open();
  await f.flush();
  return f;
}

/** Marks one specialist failed, as a run event does, so a reset shows as ready again. */
async function failAgent(f, agentId) {
  f.sockets[0].receive({ type: 'agent_error', agentId, message: 'synthetic failure' });
  await f.flush();
}

/** Runs `act` and returns how many threatlint:context events it published. */
async function contextsDuring(f, act) {
  const seen = f.events('threatlint:context');
  await act();
  await f.flush();
  return seen.length;
}

describe('Feature: choosing a pipeline re-renders the pipeline, presets and agents once', () => {
  it(
    'Scenario: Given a failed specialist and no preset, when a preset is chosen, then its agents ' +
      'form the pipeline with cleared statuses, the preset is selected and the agent cards follow',
    async () => {
      const f = await bootPipeline();
      f.emit('threatlint:configure-review', { agents: ['appsec-threat-modeler'] });
      await failAgent(f, 'appsec-threat-modeler');
      assert.deepEqual(selectedPreset(f), []);
      const card = children(f.node('workflow-presets')).find(
        item => item.querySelector('h3').textContent === PRESET_TITLES.full,
      );
      const contexts = await contextsDuring(f, () => card.click());
      assert.deepEqual(pipeline(f), [
        ['appsec-threat-modeler', 'pipeline-item ready'],
        ['appsec-secrets-scanner', 'pipeline-item ready'],
        ['appsec-dependency-auditor', 'pipeline-item ready'],
      ]);
      assert.deepEqual(selectedPreset(f), [PRESET_TITLES.full]);
      assert.deepEqual(
        agentCards(f),
        cardsWith(['appsec-threat-modeler', 'appsec-secrets-scanner', 'appsec-dependency-auditor']),
      );
      assert.equal(contexts, 1);
    },
  );

  it(
    'Scenario: Given a failed specialist, when an agent card adds another, then it joins the ' +
      'pipeline, statuses clear, no preset stays selected and the card says it is in',
    async () => {
      const f = await bootPipeline();
      await failAgent(f, 'appsec-threat-modeler');
      const card = children(f.node('agent-grid')).find(
        item => item.querySelector('h3').textContent === 'appsec-code-reviewer',
      );
      const contexts = await contextsDuring(f, () => buttonIn(card, ADD).click());
      assert.deepEqual(
        pipeline(f).map(([, className]) => className),
        Array(4).fill('pipeline-item ready'),
      );
      assert.equal(pipeline(f)[3][0], 'appsec-code-reviewer');
      assert.deepEqual(selectedPreset(f), []);
      assert.deepEqual(
        agentCards(f),
        cardsWith([
          'appsec-threat-modeler',
          'appsec-secrets-scanner',
          'appsec-dependency-auditor',
          'appsec-code-reviewer',
        ]),
      );
      assert.equal(f.toast(), 'appsec-code-reviewer added to your pipeline.');
      assert.equal(contexts, 1);
    },
  );

  it(
    'Scenario: Given a failed specialist, when the pipeline is cleared, then it is empty, no ' +
      'preset is selected and every agent card offers to add',
    async () => {
      const f = await bootPipeline();
      await failAgent(f, 'appsec-threat-modeler');
      const contexts = await contextsDuring(f, () => f.node('clear-pipeline').click());
      assert.deepEqual(pipeline(f), [[undefined, 'pipeline-empty']]);
      assert.deepEqual(selectedPreset(f), []);
      assert.deepEqual(agentCards(f), cardsWith([]));
      assert.equal(contexts, 1);
    },
  );

  it(
    'Scenario: Given a failed specialist, when another view configures a review, then the ' +
      'distinct agents form the pipeline with cleared statuses and no preset',
    async () => {
      const f = await bootPipeline();
      await failAgent(f, 'appsec-secrets-scanner');
      const agents = ['appsec-code-reviewer', 'appsec-code-reviewer', 'appsec-secrets-scanner'];
      const contexts = await contextsDuring(f, () =>
        f.emit('threatlint:configure-review', { agents }),
      );
      assert.deepEqual(pipeline(f), [
        ['appsec-code-reviewer', 'pipeline-item ready'],
        ['appsec-secrets-scanner', 'pipeline-item ready'],
      ]);
      assert.deepEqual(selectedPreset(f), []);
      assert.deepEqual(
        agentCards(f),
        cardsWith(['appsec-code-reviewer', 'appsec-secrets-scanner']),
      );
      assert.equal(f.replaced.at(-1), '#workbench');
      assert.equal(contexts, 1);
    },
  );

  it(
    'Scenario: Given a failed runtime reviewer, when runtime evidence arrives, then the runtime ' +
      'reviewer alone forms the pipeline with a cleared status and the runtime preset selected',
    async () => {
      const f = await bootPipeline();
      f.emit('threatlint:configure-review', { agents: ['appsec-runtime-reviewer'] });
      await failAgent(f, 'appsec-runtime-reviewer');
      const contexts = await contextsDuring(f, () =>
        f.emit('threatlint:runtime-evidence', { name: 'scan.json', content: '{"alerts":[]}' }),
      );
      assert.deepEqual(pipeline(f), [['appsec-runtime-reviewer', 'pipeline-item ready']]);
      assert.deepEqual(selectedPreset(f), [PRESET_TITLES.runtime]);
      assert.deepEqual(agentCards(f), cardsWith(['appsec-runtime-reviewer']));
      assert.equal(f.node('attachment-name').textContent, 'scan.json');
      assert.equal(contexts, 1);
    },
  );

  it(
    'Scenario: Given a failed fp reviewer and an open fp-reviewer report, when Triage finding is ' +
      'chosen, then the finding is attached, the fp reviewer alone forms a cleared pipeline and ' +
      'the reader closes',
    async () => {
      const finding = { id: 'F-1', title: 'SQL injection', severity: 'HIGH', body: 'Body.' };
      const report = { id: 'r1', sessionId: 's1', agentId: FP, label: 'Review', markdown: '# R' };
      const route = request =>
        request.url === '/api/report/r1/json'
          ? reply({ ...report, findings: [finding] })
          : undefined;
      const f = await bootPipeline({ route });
      f.emit('threatlint:configure-review', { agents: [FP, 'appsec-code-reviewer'] });
      await failAgent(f, FP);
      f.emit('threatlint:open-report', { previewUrl: '/api/report/r1/json' });
      await f.flush();
      assert.equal(f.node('report-dialog').open, true);
      const contexts = await contextsDuring(f, () =>
        buttonIn(f.node('report-findings'), 'Triage finding').click(),
      );
      assert.deepEqual(pipeline(f), [[FP, 'pipeline-item ready']]);
      assert.deepEqual(selectedPreset(f), []);
      assert.deepEqual(agentCards(f), cardsWith([FP]));
      assert.equal(f.node('attachment-name').textContent, 'F-1-finding.md');
      assert.equal(f.node('report-dialog').open, false);
      assert.equal(f.replaced.at(-1), '#workbench');
      assert.equal(contexts, 1);
    },
  );
});

describe('Feature: removing or moving a specialist keeps the run statuses', () => {
  it(
    'Scenario: Given a failed specialist, when another one is removed, then the rest keep ' +
      'their statuses, no preset stays selected and the removed card offers to add again',
    async () => {
      const f = await bootPipeline();
      await failAgent(f, 'appsec-threat-modeler');
      const row = children(f.node('pipeline-list'))[1];
      const contexts = await contextsDuring(f, () => buttonIn(row, '×').click());
      assert.deepEqual(pipeline(f), [
        ['appsec-threat-modeler', 'pipeline-item error'],
        ['appsec-dependency-auditor', 'pipeline-item ready'],
      ]);
      assert.deepEqual(selectedPreset(f), []);
      assert.deepEqual(
        agentCards(f),
        cardsWith(['appsec-threat-modeler', 'appsec-dependency-auditor']),
      );
      assert.equal(contexts, 1);
    },
  );

  for (const [direction, label, index, order] of [
    [
      'down',
      '↓',
      0,
      ['appsec-secrets-scanner', 'appsec-threat-modeler', 'appsec-dependency-auditor'],
    ],
    [
      'up',
      '↑',
      2,
      ['appsec-threat-modeler', 'appsec-dependency-auditor', 'appsec-secrets-scanner'],
    ],
  ]) {
    it(
      `Scenario: Given a failed specialist, when one is moved ${direction}, then the order ` +
        'swaps, statuses stay, no preset stays selected and the agent cards are not rebuilt',
      async () => {
        const f = await bootPipeline();
        await failAgent(f, 'appsec-threat-modeler');
        const cardsBefore = children(f.node('agent-grid'));
        const presetsBefore = children(f.node('workflow-presets'));
        const row = children(f.node('pipeline-list'))[index];
        const contexts = await contextsDuring(f, () => buttonIn(row, label).click());
        assert.deepEqual(
          pipeline(f).map(([id]) => id),
          order,
        );
        assert.equal(
          pipeline(f).find(([id]) => id === 'appsec-threat-modeler')[1],
          'pipeline-item error',
        );
        assert.deepEqual(selectedPreset(f), []);
        assert.notEqual(children(f.node('workflow-presets'))[0], presetsBefore[0]);
        const cardsAfter = children(f.node('agent-grid'));
        assert.equal(cardsAfter.length, cardsBefore.length);
        assert.ok(cardsAfter.every((card, i) => card === cardsBefore[i]));
        assert.equal(contexts, 1);
      },
    );
  }
});

describe('Feature: a run re-renders the pipeline, presets and agents as it starts and ends', () => {
  it(
    'Scenario: Given a ready pipeline, when a run starts and then completes, then the presets ' +
      'and agent cards lock while it runs and unlock when it ends',
    async () => {
      const f = await bootPipeline();
      f.node('start-run').click();
      await f.flush();
      assert.equal(f.sockets[0].sent.at(-1).action, 'run_pipeline');
      assert.ok(children(f.node('workflow-presets')).every(card => card.disabled));
      assert.ok(agentCards(f).every(([, , disabled]) => disabled));
      assert.deepEqual(
        plain(pipeline(f).map(([, className]) => className)),
        Array(3).fill('pipeline-item ready'),
      );
      f.sockets[0].receive({ type: 'pipeline_complete', status: 'complete' });
      await f.flush();
      assert.ok(children(f.node('workflow-presets')).every(card => !card.disabled));
      assert.ok(agentCards(f).every(([, , disabled]) => !disabled));
      assert.deepEqual(selectedPreset(f), [PRESET_TITLES.full]);
    },
  );
});
