'use strict';

// Specification of the Workbench shell's seam (web/public/app.js): boot(env) waits for the
// profile and starts createWorkbench(env), whose page capabilities (document, window, WebSocket,
// location, history, setTimeout, clearTimeout, confirm, and localStorage where it is read) come
// from env, and whose kernel comes from env.window.ThreatlintKernel. In the page env is the global
// object and app.js boots itself; where `module` is defined (Node tests only) app.js exports
// { createWorkbench, boot } and starts nothing. fetch stays a global, because every request names
// it at the call after the profile's own transport (ui-kernel-architecture's transport rule); so
// do the DOM constructors and console (CustomEvent, Option, URL, Blob, TextEncoder).

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createStorage, settle } = require('./helpers/dom.cjs');
const { FakeSocket, bootShell } = require('./helpers/shell-fixture.cjs');
const { WORKBENCH_NAMESPACES } = require('./helpers/shell-loader.cjs');

const GOLDEN = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'ui-shell-boot.golden.json'), 'utf8'),
);
const SESSIONS = [{ id: 's1', repoPath: '/repos/alpha', reportCount: 0 }];
const RETURNED = [
  'fpreviewRunning',
  'handleEvent',
  'publishContext',
  'saveSettings',
  'showView',
  'start',
  'startAvitBatch',
  'startRun',
  'state',
].sort();
const BOOT_REQUESTS = GOLDEN.requests.filter(entry => !entry.startsWith('WS '));

/**
 * A loaded (not started) shell, plus an env of recording fakes over the same page. Requests go
 * through the page's global fetch, which the fixture records: requests() lists them.
 */
async function loaded(options = {}) {
  const f = await bootShell({ seam: 'load', record: true, sessions: SESSIONS, ...options });
  const calls = { sockets: [], timers: [] };
  const env = {
    document: f.document,
    window: f.window,
    location: f.location,
    history: { replaceState() {} },
    clearTimeout() {},
    confirm: () => false,
    localStorage: createStorage(new Map([['threatlint.last-session.v2', 's1']])),
    WebSocket: function WebSocket(url) {
      calls.sockets.push(url);
      return new FakeSocket(url, []);
    },
    setTimeout: (callback, delay) => calls.timers.push(delay),
  };
  const requests = () => f.timeline.filter(entry => !entry.startsWith('WS '));
  return { f, env, calls, requests };
}

describe('Feature: app.js exports its seam to Node and starts nothing there', () => {
  it(
    'Scenario: Given app.js loaded where module is defined, when it runs, then it exports ' +
      'exactly createWorkbench and boot, sends no request, opens no socket and adds no global',
    async () => {
      const { f } = await loaded();
      assert.deepEqual(Object.keys(f.workbench).sort(), ['boot', 'createWorkbench']);
      assert.deepEqual(f.timeline, []);
      assert.deepEqual(f.registrations, []);
      assert.deepEqual(Object.keys(f.context).sort(), f.globalsBefore);
      assert.deepEqual(
        Object.keys(f.window).sort(),
        [...f.windowBefore, ...WORKBENCH_NAMESPACES].sort(),
      );
    },
  );

  it(
    'Scenario: Given the exports, when createWorkbench(env) is called, then it returns exactly ' +
      'the documented names, and sends nothing, opens nothing and registers no listener',
    async () => {
      const { f, env, calls, requests } = await loaded();
      const workbench = f.workbench.createWorkbench(env);
      await settle(5);
      assert.deepEqual(Object.keys(workbench).sort(), RETURNED);
      assert.deepEqual(calls, { sockets: [], timers: [] });
      assert.deepEqual(requests(), []);
      assert.deepEqual(f.registrations, []);
      assert.equal(workbench.state.view, 'workbench');
    },
  );

  it(
    'Scenario: Given a workbench created with the default routes, when start() runs, then the ' +
      'requests, the listeners and the socket equal the golden recorded from the booting page',
    async () => {
      const f = await bootShell({
        seam: true,
        record: true,
        sessions: SESSIONS,
        lastSession: 's1',
      });
      assert.deepEqual(f.timeline, GOLDEN.requests);
      f.sockets[0].open();
      await f.flush();
      assert.deepEqual(f.listeners(), GOLDEN.listeners);
    },
  );

  it(
    'Scenario: Given env fakes and throwing globals of the same names, when start() runs, then ' +
      'the env fakes are used, the throwing globals never, and requests use the global fetch',
    async () => {
      const { f, env, calls, requests } = await loaded();
      const touched = [];
      for (const name of ['WebSocket', 'setTimeout', 'clearTimeout', 'confirm']) {
        f.context[name] = () => {
          touched.push(name);
          throw new Error(`global ${name} used`);
        };
      }
      Object.defineProperty(f.context, 'localStorage', {
        configurable: true,
        get() {
          touched.push('localStorage');
          return createStorage();
        },
      });
      f.workbench.createWorkbench(env).start();
      await settle(25);
      assert.deepEqual(requests(), BOOT_REQUESTS);
      assert.deepEqual(calls.sockets, ['ws://workbench.test/']);
      assert.deepEqual(touched, []);
    },
  );
});

describe('Feature: boot waits for the profile and stops on its failure', () => {
  it(
    'Scenario: Given a profile whose ready rejects, when boot(env) runs, then the status reads ' +
      'Profile unavailable with the reason and no Workbench is created',
    async () => {
      const { f, env, calls, requests } = await loaded();
      const ready = Promise.reject(new Error('synthetic: profile store offline'));
      ready.catch(() => {});
      f.window.ThreatlintProfile = { ready };
      await f.workbench.boot(env);
      assert.equal(f.node('connection-status').textContent, 'Profile unavailable');
      assert.equal(f.node('run-summary').textContent, 'synthetic: profile store offline');
      assert.deepEqual(calls, { sockets: [], timers: [] });
      assert.deepEqual(requests(), []);
      assert.deepEqual(f.registrations, []);
    },
  );

  it(
    'Scenario: Given an env whose localStorage getter throws, when boot(env) runs with a web ' +
      'profile and then without one, then the first boots on the profile storage and the ' +
      'second rejects with the storage error before any request',
    async () => {
      const blocked = base => {
        const env = { ...base };
        Object.defineProperty(env, 'localStorage', {
          get() {
            throw new Error('synthetic: browser storage is blocked');
          },
        });
        return env;
      };
      const web = await loaded();
      web.f.window.ThreatlintProfile = {
        ready: Promise.resolve(),
        web: true,
        user: { id: 'p1' },
        permissions: { read: true, review: true },
        storage: createStorage(new Map([['threatlint.last-session.v2', 's1']])),
        check: async () => true,
      };
      await web.f.workbench.boot(blocked(web.env));
      await settle(25);
      assert.deepEqual(web.requests(), BOOT_REQUESTS);
      assert.deepEqual(web.calls.sockets, ['ws://workbench.test/?profile=p1']);
      const plain = await loaded();
      await assert.rejects(plain.f.workbench.boot(blocked(plain.env)), {
        message: 'synthetic: browser storage is blocked',
      });
      assert.deepEqual(plain.requests(), []);
      assert.deepEqual(plain.f.registrations, []);
    },
  );
});
