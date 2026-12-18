'use strict';

// Characterisation pins for the Workbench pipeline views (web/public/app.js): every path that
// changes the pipeline, and what it re-renders. A path either re-renders the pipeline, the
// presets and the agent cards together, or (moving a specialist up or down) only the pipeline and
// the presets. Paths that choose a new pipeline also clear the run statuses; removing or moving
// one keeps them. Each action publishes the shared context exactly once.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { descendants, plain } = require('./helpers/dom.cjs');
const { bootShell, buttonIn, reply } = require('./helpers/shell-fixture.cjs');

const SESSION = { id: 's1', repoPath: '/repos/alpha', reportCount: 0 };
const FP = 'appsec-findings-reviewer';
const PRESET_TITLES = {
  triage: 'Find signal in the noise',
  full: 'Security baseline',
  runtime: 'Runtime scan',
  vulnscan: 'Scan for vulnerabilities',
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
    'Scenario: Given a failed findings reviewer and an open findings-reviewer report, when Triage finding is ' +
      'chosen, then the finding is attached, the findings reviewer alone forms a cleared pipeline and ' +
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

describe('Feature: a preset with dependencies sends them while the pipeline is still its own', () => {
  const VULN = ['appsec-dependency-auditor', 'appsec-vulnerability-scanner'];
  const presetCard = (f, title) =>
    children(f.node('workflow-presets')).find(
      item => item.querySelector('h3').textContent === title,
    );

  it(
    'Scenario: Given the Scan for vulnerabilities preset, when a run starts, then its agents and ' +
      'the scanner-after-auditor dependency are sent',
    async () => {
      const f = await bootPipeline();
      presetCard(f, PRESET_TITLES.vulnscan).click();
      await f.flush();
      assert.deepEqual(selectedPreset(f), [PRESET_TITLES.vulnscan]);
      f.node('start-run').click();
      await f.flush();
      const sent = f.sockets[0].sent.at(-1);
      assert.equal(sent.action, 'run_pipeline');
      assert.deepEqual(sent.agentIds, VULN);
      assert.deepEqual(sent.execution.dependencies, {
        'appsec-vulnerability-scanner': ['appsec-dependency-auditor'],
      });
    },
  );

  it(
    'Scenario: Given the preset, when a specialist is removed or the default preset runs, then ' +
      'no dependencies are sent',
    async () => {
      const f = await bootPipeline();
      f.node('start-run').click();
      await f.flush();
      assert.equal(Object.hasOwn(f.sockets[0].sent.at(-1).execution, 'dependencies'), false);
      f.sockets[0].receive({ type: 'pipeline_complete', status: 'complete' });
      await f.flush();
      presetCard(f, PRESET_TITLES.vulnscan).click();
      await f.flush();
      buttonIn(children(f.node('pipeline-list'))[0], '×').click();
      await f.flush();
      f.node('start-run').click();
      await f.flush();
      const sent = f.sockets[0].sent.at(-1);
      assert.deepEqual(sent.agentIds, ['appsec-vulnerability-scanner']);
      assert.equal(Object.hasOwn(sent.execution, 'dependencies'), false);
    },
  );
});

describe('Feature: the Runtime scan and triage presets say what they need', () => {
  const presetCard = (f, title) =>
    children(f.node('workflow-presets')).find(
      item => item.querySelector('h3').textContent === title,
    );

  it(
    'Scenario: Given no runtime evidence, when Runtime scan is chosen, then its two agents load ' +
      'and the toast points to Scan running app and Supporting documentation',
    async () => {
      const f = await bootPipeline();
      presetCard(f, PRESET_TITLES.runtime).click();
      await f.flush();
      assert.deepEqual(
        pipeline(f).map(([id]) => id),
        ['appsec-runtime-reviewer', 'appsec-security-test-planner'],
      );
      assert.equal(
        f.toast(),
        'No runtime evidence yet. Scan the app in Scan running app, then choose Review evidence ' +
          'with specialists to bring it here. Supporting docs or code added under Supporting ' +
          'documentation sharpen the review.',
      );
    },
  );

  it(
    'Scenario: Given runtime evidence attached, when Runtime scan is chosen, then no toast ' +
      'replaces the attachment notice',
    async () => {
      const f = await bootPipeline();
      f.emit('threatlint:runtime-evidence', { name: 'scan.json', content: '{"alerts":[]}' });
      await f.flush();
      const notice = f.toast();
      presetCard(f, PRESET_TITLES.runtime).click();
      await f.flush();
      assert.equal(f.toast(), notice);
    },
  );

  it(
    'Scenario: Given no attachment, when Find signal in the noise is chosen, then the toast ' +
      'names ticket IDs from a configured issue tracker',
    async () => {
      const f = await bootPipeline();
      presetCard(f, PRESET_TITLES.triage).click();
      await f.flush();
      assert.equal(
        f.toast(),
        'Attach scanner findings, enter ticket IDs from a configured issue tracker, ' +
          'or specify a findings path in the review scope.',
      );
    },
  );
});

describe('Feature: custom workflows are saved to the profile, chosen, and soft-deleted', () => {
  const KEY = 'threatlint.custom-workflows.v1';
  const OTHER = { id: 's2', repoPath: '/repos/beta', reportCount: 0 };
  const AT = '2026-12-01T00:00:00.000Z';
  const saved = (overrides = {}) => ({
    id: 'cw-one',
    name: 'Release check',
    agents: ['appsec-code-reviewer', 'appsec-secrets-scanner'],
    targets: ['s2'],
    createdAt: AT,
    updatedAt: AT,
    deletedAt: null,
    ...overrides,
  });
  const store = workflows => [[KEY, JSON.stringify({ version: 1, workflows })]];
  const stored = f => JSON.parse(f.entries.get(KEY));
  const cardTitles = f =>
    children(f.node('workflow-presets')).map(item => item.querySelector('h3').textContent);
  const customCard = (f, name) =>
    children(f.node('workflow-presets')).find(
      item =>
        item.className.split(' ').includes('custom-workflow-card') &&
        item.querySelector('h3').textContent === name,
    );
  const checkboxes = f =>
    descendants(f.node('custom-workflow-agents'), n => n.localName === 'input');

  it(
    'Scenario: Given no saved workflow, when the builder is filled and saved, then the workflow ' +
      'is stored with the selected targets, shown after the presets and loaded into the pipeline',
    async () => {
      const f = await bootPipeline({ sessions: [SESSION, OTHER] });
      const titles = cardTitles(f);
      assert.equal(titles.at(-1), 'Build a custom workflow');
      children(f.node('workflow-presets')).at(-1).click();
      assert.equal(f.node('custom-workflow-dialog').open, true);
      assert.equal(f.node('custom-workflow-title').textContent, 'Build a custom workflow');
      // A new workflow starts from the pipeline: the three default specialists are checked.
      assert.deepEqual(
        checkboxes(f)
          .filter(box => box.checked)
          .map(box => box.value),
        ['appsec-threat-modeler', 'appsec-secrets-scanner', 'appsec-dependency-auditor'],
      );
      assert.deepEqual(
        children(f.node('custom-workflow-targets')).map(item => item.textContent),
        ['alpha'],
      );
      for (const box of checkboxes(f))
        box.checked = ['appsec-code-reviewer', FP].includes(box.value);
      f.node('custom-workflow-name').value = '  Weekly triage  ';
      f.submit('custom-workflow-form');
      await f.flush();
      assert.equal(f.node('custom-workflow-dialog').open, false);
      const [workflow] = stored(f).workflows;
      assert.equal(stored(f).version, 1);
      assert.equal(workflow.name, 'Weekly triage');
      assert.deepEqual(workflow.agents, ['appsec-code-reviewer', FP]);
      assert.deepEqual(workflow.targets, ['s1']);
      assert.equal(workflow.deletedAt, null);
      assert.match(workflow.id, /^cw-/);
      assert.deepEqual(cardTitles(f), [...titles, 'Weekly triage']);
      assert.deepEqual(selectedPreset(f), ['Weekly triage']);
      assert.deepEqual(
        pipeline(f).map(([id]) => id),
        ['appsec-code-reviewer', FP],
      );
    },
  );

  it(
    'Scenario: Given the builder, when the name is empty, too long or taken, or no specialist ' +
      'is checked, then it says why and nothing is stored',
    async () => {
      const f = await bootPipeline({ stored: store([saved()]) });
      const before = f.entries.get(KEY);
      children(f.node('workflow-presets'))
        .find(item => item.querySelector('h3').textContent === 'Build a custom workflow')
        .click();
      for (const [name, check, error] of [
        ['   ', true, 'Name this workflow.'],
        ['x'.repeat(81), true, 'Use a name of up to 80 characters.'],
        ['release CHECK', true, 'Another custom workflow has this name.'],
        ['Fine', false, 'Choose at least one specialist.'],
      ]) {
        f.node('custom-workflow-name').value = name;
        for (const box of checkboxes(f)) box.checked = check;
        f.submit('custom-workflow-form');
        await f.flush();
        assert.equal(f.node('custom-workflow-error').textContent, error, name);
        assert.equal(f.node('custom-workflow-dialog').open, true);
        assert.equal(f.entries.get(KEY), before);
      }
      // Eighty visible characters are fine, though they take more UTF-16 units.
      f.node('custom-workflow-name').value = 'é'.repeat(79) + '👍🏽';
      for (const box of checkboxes(f)) box.checked = box.value === FP;
      f.submit('custom-workflow-form');
      await f.flush();
      assert.equal(stored(f).workflows.length, 2);
    },
  );

  it(
    'Scenario: Given a saved workflow whose second target is gone, when it is chosen, then the ' +
      'remaining target and its specialists load and a warning names what is missing',
    async () => {
      const f = await bootPipeline({
        sessions: [SESSION, OTHER],
        stored: store([saved({ targets: ['s2', 'gone'] })]),
      });
      const contexts = f.events('threatlint:context');
      customCard(f, 'Release check').querySelectorAll('button')[0].click();
      await f.flush();
      assert.equal(
        contexts
          .at(-1)
          .targets.map(target => target.id)
          .join(),
        's2',
      );
      assert.deepEqual(
        pipeline(f).map(([id]) => id),
        ['appsec-code-reviewer', 'appsec-secrets-scanner'],
      );
      assert.deepEqual(selectedPreset(f), ['Release check']);
      assert.equal(
        f.toast(),
        'Release check: 1 of its repositories and branches is no longer available. Edit it to choose others.',
      );
      assert.equal(f.node('toast').classList.contains('warning'), true);
    },
  );

  for (const [what, agents] of [
    ['the retired findings reviewer id', ['appsec-fp-reviewer', 'appsec-code-reviewer']],
    ['both the retired and the current id', ['appsec-fp-reviewer', FP, 'appsec-code-reviewer']],
  ])
    it(`Scenario: Given a saved workflow naming ${what}, when it is chosen, then the current agent loads once and storage is unchanged`, async () => {
      const before = store([saved({ agents })]);
      const f = await bootPipeline({ sessions: [SESSION, OTHER], stored: before });
      customCard(f, 'Release check').querySelectorAll('button')[0].click();
      await f.flush();
      assert.deepEqual(
        pipeline(f).map(([id]) => id),
        [FP, 'appsec-code-reviewer'],
      );
      assert.equal(f.node('toast').classList.contains('warning'), false);
      assert.equal(f.entries.get(KEY), before[0][1]);
    });

  it(
    'Scenario: Given a saved workflow, when Delete is confirmed, then it is hidden and its ' +
      'record is kept with deletedAt set; when refused, nothing changes',
    async () => {
      const refused = await bootPipeline({ stored: store([saved()]) });
      buttonIn(customCard(refused, 'Release check'), 'Delete').click();
      await refused.flush();
      assert.equal(stored(refused).workflows[0].deletedAt, null);
      assert.ok(customCard(refused, 'Release check'));

      const f = await bootPipeline({ stored: store([saved()]), confirm: true });
      buttonIn(customCard(f, 'Release check'), 'Delete').click();
      await f.flush();
      const [record] = stored(f).workflows;
      assert.equal(record.id, 'cw-one');
      assert.equal(record.name, 'Release check');
      assert.ok(!Number.isNaN(Date.parse(record.deletedAt)));
      assert.equal(customCard(f, 'Release check'), undefined);
      assert.equal(f.toast(), 'Release check deleted.');
    },
  );

  it(
    'Scenario: Given a saved workflow, when Edit is chosen and saved, then the same record is ' +
      'updated in place',
    async () => {
      const f = await bootPipeline({ sessions: [SESSION, OTHER], stored: store([saved()]) });
      buttonIn(customCard(f, 'Release check'), 'Edit').click();
      await f.flush();
      assert.equal(f.node('custom-workflow-dialog').open, true);
      assert.equal(f.node('custom-workflow-title').textContent, 'Edit custom workflow');
      assert.equal(f.node('custom-workflow-name').value, 'Release check');
      f.node('custom-workflow-name').value = 'Release gate';
      f.submit('custom-workflow-form');
      await f.flush();
      const { workflows } = stored(f);
      assert.equal(workflows.length, 1);
      assert.equal(workflows[0].id, 'cw-one');
      assert.equal(workflows[0].name, 'Release gate');
      assert.equal(workflows[0].createdAt, AT);
      assert.deepEqual(workflows[0].targets, ['s2']);
    },
  );

  it(
    'Scenario: Given a saved workflow whose order differs from the registry, when Edit adds a ' +
      'specialist and saves, then the saved order is kept and the new specialist comes last',
    async () => {
      const f = await bootPipeline({
        sessions: [SESSION, OTHER],
        stored: store([saved({ agents: [FP, 'appsec-code-reviewer'] })]),
      });
      buttonIn(customCard(f, 'Release check'), 'Edit').click();
      await f.flush();
      assert.equal(f.node('custom-workflow-agent-range').textContent, '1 to 6');
      for (const box of checkboxes(f))
        box.checked = [FP, 'appsec-code-reviewer', 'appsec-threat-modeler'].includes(box.value);
      f.submit('custom-workflow-form');
      await f.flush();
      const expected = [FP, 'appsec-code-reviewer', 'appsec-threat-modeler'];
      assert.deepEqual(stored(f).workflows[0].agents, expected);
      assert.deepEqual(
        pipeline(f).map(([id]) => id),
        expected,
      );
    },
  );

  it(
    'Scenario: Given a saved workflow none of whose specialists is available, when Edit is ' +
      'chosen and saved, then its own targets are selected and kept, not the earlier selection',
    async () => {
      const f = await bootPipeline({
        sessions: [SESSION, OTHER],
        stored: store([saved({ agents: ['appsec-retired-agent'] })]),
      });
      buttonIn(customCard(f, 'Release check'), 'Edit').click();
      await f.flush();
      assert.equal(f.node('custom-workflow-dialog').open, true);
      assert.deepEqual(
        children(f.node('custom-workflow-targets')).map(item => item.textContent),
        ['beta'],
      );
      for (const box of checkboxes(f)) box.checked = box.value === FP;
      f.submit('custom-workflow-form');
      await f.flush();
      const [workflow] = stored(f).workflows;
      assert.deepEqual(workflow.agents, [FP]);
      assert.deepEqual(workflow.targets, ['s2']);
    },
  );

  it(
    'Scenario: Given a saved workflow whose targets cannot be selected, when Edit is chosen, ' +
      'then the error shows and the dialog stays closed',
    async () => {
      const f = await bootPipeline({
        sessions: [SESSION, OTHER],
        stored: store([saved()]),
        route: request =>
          request.url.split('?')[0] === '/api/session/s2'
            ? reply({ error: 'synthetic session failure' }, { status: 500 })
            : undefined,
      });
      buttonIn(customCard(f, 'Release check'), 'Edit').click();
      await f.flush();
      assert.notEqual(f.node('custom-workflow-dialog').open, true);
      assert.equal(f.node('toast').classList.contains('error'), true);
    },
  );

  it(
    'Scenario: Given the dialog, when Add repository or branch is pressed, then the shell is ' +
      'asked to add a repository',
    async () => {
      const f = await bootPipeline();
      children(f.node('workflow-presets')).at(-1).click();
      const asked = f.events('threatlint:choose-repository');
      f.node('custom-workflow-add-target').click();
      await f.flush();
      assert.deepEqual(plain(asked), [{ add: true }]);
      assert.equal(f.node('repository-dialog').open, true);
    },
  );

  for (const [what, value] of [
    ['text that is not JSON', '{not json'],
    ['another shape', JSON.stringify([1, 2])],
    ['a version this build does not know', JSON.stringify({ version: 2, workflows: [saved()] })],
  ])
    it(`Scenario: Given ${what} in storage, when the page boots, then only the builder shows`, async () => {
      const f = await bootPipeline({ stored: [[KEY, value]] });
      assert.equal(f.node('toast').classList.contains('error'), false);
      assert.equal(cardTitles(f).at(-1), 'Build a custom workflow');
      assert.equal(children(f.node('pipeline-list')).length, 3);
    });

  it(
    'Scenario: Given stored records this build cannot read beside a good one, when a new ' +
      'workflow is saved, then the good one shows and the unreadable records are kept verbatim',
    async () => {
      const bad = [{ id: 'cw-bad', name: '', agents: [] }, 'junk', saved({ id: 'cw-one' })];
      const f = await bootPipeline({ stored: store([saved(), ...bad]) });
      assert.deepEqual(
        children(f.node('workflow-presets'))
          .filter(item => item.className.split(' ').includes('custom-workflow-card'))
          .map(item => item.querySelector('h3').textContent),
        ['Release check'],
      );
      children(f.node('workflow-presets'))
        .find(item => item.querySelector('h3').textContent === 'Build a custom workflow')
        .click();
      f.node('custom-workflow-name').value = 'Second';
      f.submit('custom-workflow-form');
      await f.flush();
      const { workflows } = stored(f);
      assert.deepEqual(
        workflows.map(item => (typeof item === 'string' ? item : item.name)),
        ['Release check', 'Second', '', 'junk', 'Release check'],
      );
    },
  );

  it(
    'Scenario: Given a saved workflow, when a run starts, then its card controls lock until the ' +
      'run ends',
    async () => {
      const f = await bootPipeline({ stored: store([saved()]) });
      f.node('start-run').click();
      await f.flush();
      const locked = customCard(f, 'Release check').querySelectorAll('button');
      assert.equal(locked.length, 3);
      assert.ok(locked.every(item => item.disabled));
      f.sockets[0].receive({ type: 'pipeline_complete', status: 'complete' });
      await f.flush();
      assert.ok(
        customCard(f, 'Release check')
          .querySelectorAll('button')
          .every(b => !b.disabled),
      );
    },
  );
});
