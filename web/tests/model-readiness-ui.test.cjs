'use strict';

const { it } = require('node:test');
const assert = require('node:assert/strict');
const {
  DetailEvent,
  FakeElement,
  createDocument,
  createStorage,
  loadWithKernel,
  settle,
} = require('./helpers/dom.cjs');
const { loadShell } = require('./helpers/shell-loader.cjs');

// Local extension: app.js wires far more of the page than these scenarios touch, so whatever it
// selects inside an element simply exists, and lists it would loop over are empty.
class AppElement extends FakeElement {
  querySelector() {
    this.control ||= new AppElement();
    return this.control;
  }

  querySelectorAll() {
    return [];
  }
}

async function fixture(preferences) {
  const entries = new Map([['threatlint.preferences.v2', JSON.stringify(preferences)]]);
  const document = createDocument({ autoCreate: true, readyState: 'loading', Element: AppElement });
  const node = id => document.getElementById(id);
  // A selector is answered like an id: one remembered stand-in per distinct selector.
  Object.assign(document, { querySelector: node, querySelectorAll: () => [] });
  const window = new EventTarget(),
    sent = [],
    requests = [];
  window.ThreatlintActivityLog = { createActivityLog: () => ({ clear() {} }) };
  const control = () => document.createElement('div');
  window.ThreatlintPlatformControls = {
    batchControls: control,
    reviewOptions: () => ({}),
    setLocked() {},
    workerControl: control,
  };
  const fetch = async (url, options = {}) => {
    requests.push({ url, ...options });
    return {
      ok: true,
      json: async () => (options.method === 'PUT' ? { preferences: JSON.parse(options.body) } : []),
    };
  };
  const globals = {
    document,
    window,
    localStorage: createStorage(entries),
    fetch,
    URL,
    CustomEvent: DetailEvent,
    setTimeout: () => 0,
    clearTimeout() {},
    location: { hash: '' },
    console,
  };
  // Use the actual state transitions while skipping unrelated boot-time integrations and sockets:
  // the Workbench is created from app.js's exports and never started.
  const { context, workbench } = loadShell(globals, { exports: true });
  const app = workbench.createWorkbench(context);
  await settle();
  document.addEventListener('threatlint:request-context', () => app.publishContext());
  loadWithKernel('chat.js', context);
  loadWithKernel('poller-pager.js', context);
  loadWithKernel('scan-import.js', context);
  node('view-scanimport').hidden = true;
  document.dispatchEvent(new Event('DOMContentLoaded'));
  Object.assign(app.state, {
    connected: true,
    session: { id: 'fixture-session', repoPath: '/fixture/repository' },
    ws: { send: value => sent.push(JSON.parse(value)) },
  });
  node('pipeline-concurrency').value = '1';
  node('pipeline-execution-mode').value = 'sequential';
  return { app, node, entries, sent, requests, document };
}

it('makes default remote CLI models ready for review, chat and triage without an authorization bootstrap', async () => {
  for (const provider of ['codex', 'claude-code']) {
    const f = await fixture({ provider, models: { [provider]: '' } });
    f.app.state.config.providers[provider] = true;
    f.app.publishContext();
    assert.equal(f.node('chat-input').disabled, false);
    assert.equal(f.node('scanimport-start').textContent, 'Triage findings');
    await f.app.startRun();
    assert.equal(f.sent.length, 1);
    assert.equal(f.sent[0].action, 'run_pipeline');
    assert.equal(f.sent[0].provider, provider);
    assert.equal(f.sent[0].model, '');
    assert.equal(Object.hasOwn(f.sent[0], 'remoteAuthorizations'), false);
  }
});

it('keeps an unconfigured model unavailable', async () => {
  const f = await fixture({
    provider: 'openai',
    models: { openai: '' },
    remoteAuthorizations: ['openai'],
  });
  f.app.publishContext();
  assert.equal(f.node('chat-input').disabled, true);
  assert.equal(f.node('scanimport-start').textContent, 'Import without review');
});
