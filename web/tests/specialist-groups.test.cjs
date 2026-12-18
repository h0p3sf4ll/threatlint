'use strict';
/**
 * Feature: the Design and Specialist views show every agent, except one reviewed exclusion.
 *
 * web/public/specialist-workflows.js keeps its own group table and silently drops an id the
 * payload lacks, so a new agent could never appear in the browser and nothing would fail. These
 * scenarios run the real script in the fake DOM against the real GET /api/agents payload.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

// The payload describes the packaged definitions, never a developer's override directory.
delete process.env.THREATLINT_DATA_DIR;

const { AGENTS, publicAgent } = require('../lib/agents.cjs');
const {
  DetailEvent,
  createDocument,
  loadPublicScript,
  response,
  settle,
} = require('./helpers/dom.cjs');

/** Served elsewhere: the findings triage view runs the findings reviewer. */
const EXCLUDED = ['appsec-findings-reviewer'];
const VIEWS = ['view-designreviews', 'view-specialistreviews'];

function textOf(node) {
  if (node.nodeType === 3) return node.data;
  return (node.childNodes || []).map(textOf).join('');
}

async function render(agents) {
  const document = createDocument({ ids: VIEWS });
  for (const id of VIEWS) {
    const root = document.getElementById(id);
    const tabs = document.createElement('div');
    tabs.setAttribute('role', 'tablist');
    const panels = document.createElement('div');
    panels.className = 'specialist-panels';
    root.append(tabs, panels);
  }
  const fetched = [];
  const fetch = async url => {
    fetched.push(url);
    return response(agents);
  };
  loadPublicScript('specialist-workflows.js', {
    document,
    window: {},
    fetch,
    CustomEvent: DetailEvent,
    Event,
  });
  await settle(4);
  const cards = [...document.querySelectorAll('[data-agent-id]')].map(card => card.dataset.agentId);
  const text = VIEWS.map(id => textOf(document.getElementById(id))).join('\n');
  return { cards, text, fetched };
}

const payload = () =>
  Object.values(AGENTS).map(agent => JSON.parse(JSON.stringify(publicAgent(agent))));

describe('Feature: the browser specialist groups are a closed list', () => {
  it(
    'Scenario: Given the real payload, when the script runs, then every agent but the reviewed ' +
      'exclusion has exactly one card and no card is unknown',
    async () => {
      const { cards, text, fetched } = await render(payload());
      assert.deepEqual(fetched, ['/api/agents']);
      const expected = Object.keys(AGENTS).filter(id => !EXCLUDED.includes(id));
      assert.equal(new Set(cards).size, cards.length, 'an agent has two cards');
      assert.deepEqual([...cards].sort(), [...expected].sort());
      assert.doesNotMatch(text, /unavailable/);
    },
  );

  it(
    'Scenario: Given the reviewed exclusion, when compared with the registry, then it names a ' +
      'registered agent',
    () => {
      for (const id of EXCLUDED) assert.ok(Object.hasOwn(AGENTS, id), id);
    },
  );

  it(
    'Scenario: Given a payload without appsec-crypto-reviewer, when the script runs, then that ' +
      'card is absent and every other card renders',
    async () => {
      const agents = payload().filter(agent => agent.id !== 'appsec-crypto-reviewer');
      const { cards } = await render(agents);
      const expected = Object.keys(AGENTS).filter(
        id => !EXCLUDED.includes(id) && id !== 'appsec-crypto-reviewer',
      );
      assert.deepEqual([...cards].sort(), [...expected].sort());
    },
  );
});
