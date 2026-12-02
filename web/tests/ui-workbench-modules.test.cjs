'use strict';

// Specification of each Workbench shell module's factory (web/public/workbench-*.js) on its own,
// with recording fakes for env and the shell: creating an instance does nothing but define its
// functions, it returns exactly its documented names, an instance only ever touches the state it
// was given, and its wire function binds exactly its own controls, in order.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createDocument, loadWithKernel, plain, settle } = require('./helpers/dom.cjs');

/** Loads `file` into a fresh page with the kernel and returns { factory, document }. */
function loadModule(file, namespace, factory) {
  const document = createDocument({ autoCreate: true });
  const window = {};
  const context = loadWithKernel(file, { window, document });
  return { create: window[namespace][factory], kernel: window.ThreatlintKernel, document, context };
}

/** Recording fakes: every request, toast, listener and element write. */
function fakes(document, state, answers = {}) {
  const calls = { requests: [], toasts: [], listeners: [], writes: [] };
  const $ = id => {
    const node = document.getElementById(id);
    if (!node.recorded) {
      node.recorded = true;
      const own = node.addEventListener.bind(node);
      node.addEventListener = (type, listener) => {
        calls.listeners.push([id, type]);
        own(type, listener);
      };
    }
    return node;
  };
  const shell = {
    $,
    state,
    request: async (url, options = {}) => {
      calls.requests.push([options.method || 'GET', url]);
      return answers[url] ?? {};
    },
    toast: message => calls.toasts.push(message),
    button: () => document.createElement('button'),
    cachePreferences: () => calls.writes.push('cachePreferences'),
  };
  return { calls, shell };
}

const freshState = () => ({
  preferences: { snowInstance: '' },
  credentials: { snowClientId: '', snowClientSecret: '' },
  config: { servicenow: {} },
  snowSaved: null,
});

const MODULES = [
  {
    file: 'workbench-integration-settings.js',
    namespace: 'ThreatlintWorkbenchIntegrationSettings',
    factory: 'createIntegrationSettings',
    returns: [
      'fillServiceNowForm',
      'loadAdoSettings',
      'loadGithubSettings',
      'loadSavedServiceNow',
      'loadSemgrepSettings',
      'servicenowReady',
      'wireIntegrationSettings',
    ],
    wire: 'wireIntegrationSettings',
    wired: [
      ['servicenow-form', 'submit'],
      ['semgrep-form', 'submit'],
      ['ado-form', 'submit'],
      ['ado-auth-mode', 'change'],
      ['github-form', 'submit'],
      ['github-remove', 'click'],
      ['github-use-app', 'change'],
      ['snow-read-parameters', 'click'],
    ],
  },
];

for (const spec of MODULES) {
  describe(`Feature: ${spec.file} creates a stateless instance over the state it is given`, () => {
    const make = (state = freshState(), answers = {}) => {
      const loaded = loadModule(spec.file, spec.namespace, spec.factory);
      const { calls, shell } = fakes(loaded.document, state, answers);
      const env = { window: { ThreatlintKernel: loaded.kernel }, confirm: () => false };
      return { instance: loaded.create(env, shell), calls, state };
    };

    it(
      'Scenario: Given recording fakes, when the factory is called, then nothing is requested, ' +
        'toasted, written or wired, and it returns exactly its documented functions',
      async () => {
        const { instance, calls } = make();
        await settle(3);
        assert.deepEqual(Object.keys(instance).sort(), [...spec.returns].sort());
        for (const name of spec.returns) assert.equal(typeof instance[name], 'function', name);
        assert.deepEqual(calls, { requests: [], toasts: [], listeners: [], writes: [] });
      },
    );

    it(
      'Scenario: Given an instance, when its wire function runs, then it binds exactly its own ' +
        'controls, in order',
      () => {
        const { instance, calls } = make();
        instance[spec.wire]();
        assert.deepEqual(calls.listeners, spec.wired);
      },
    );
  });
}

describe('Feature: two integration-settings instances never share state', () => {
  it(
    'Scenario: Given two instances over two states, when one loads the saved ServiceNow ' +
      'settings, then only its state changes and the other still reports not ready',
    async () => {
      const spec = MODULES[0];
      const create = state => {
        const loaded = loadModule(spec.file, spec.namespace, spec.factory);
        const answers = {
          '/api/servicenow/settings': {
            instance: 'https://a.service-now.com',
            clientId: 'a',
            hasSecret: true,
          },
        };
        const { shell } = fakes(loaded.document, state, answers);
        return loaded.create({ window: { ThreatlintKernel: loaded.kernel } }, shell);
      };
      const first = freshState();
      const second = freshState();
      const a = create(first);
      const b = create(second);
      await a.loadSavedServiceNow();
      assert.equal(first.preferences.snowInstance, 'https://a.service-now.com');
      assert.equal(a.servicenowReady(), true);
      assert.deepEqual(plain(second), plain(freshState()));
      assert.equal(b.servicenowReady(), false);
    },
  );
});
