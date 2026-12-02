'use strict';

// Characterisation pins for how the Workbench shell (web/public/app.js) boots: the requests in
// order up to the runner socket, every listener it registers, the desktop menu hook, and what it
// does when the profile or browser storage fails. The listener golden is compared per target and
// event type, so regrouping wireEvents or moving bindings into modules keeps it while each
// binding stays on its target, with its handler, in its order.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { bootShell } = require('./helpers/shell-fixture.cjs');
const { scriptsBeforeApp } = require('./helpers/shell-loader.cjs');

const GOLDEN = JSON.parse(
  fs.readFileSync(path.join(__dirname, 'fixtures', 'ui-shell-boot.golden.json'), 'utf8'),
);
const SESSIONS = [{ id: 's1', repoPath: '/repos/alpha', reportCount: 0 }];

/** A reviewer with a remembered workspace and the default routes. */
const bootReviewer = (options = {}) =>
  bootShell({ record: true, sessions: SESSIONS, lastSession: 's1', ...options });

/** The namespace a shell module registers (workbench-reports.js: ThreatlintWorkbenchReports). */
const shellNamespace = file =>
  `ThreatlintWorkbench${/^workbench-([a-z-]+)\.js$/
    .exec(file)[1]
    .split('-')
    .map(part => part[0].toUpperCase() + part.slice(1))
    .join('')}`;

/** Runs `boot` with unhandled rejections captured instead of failing the process. */
async function capturingRejections(boot) {
  const reasons = [];
  const listeners = process.listeners('unhandledRejection');
  process.removeAllListeners('unhandledRejection');
  const capture = reason => reasons.push(reason);
  process.on('unhandledRejection', capture);
  try {
    const f = await boot();
    await new Promise(resolve => setImmediate(resolve));
    return { f, reasons };
  } finally {
    process.removeListener('unhandledRejection', capture);
    for (const listener of listeners) process.on('unhandledRejection', listener);
  }
}

describe('Feature: the shell boots in a fixed order and opens the runner socket last', () => {
  it(
    'Scenario: Given a reviewer with a remembered workspace, when the page boots, then the ' +
      'requests go out in the recorded order and the socket opens after the last of them',
    async () => {
      const f = await bootReviewer();
      assert.deepEqual(f.timeline, GOLDEN.requests);
      assert.equal(f.timeline.at(-1), 'WS ws://workbench.test/');
      assert.equal(f.sockets.length, 1);
    },
  );

  it(
    'Scenario: Given the same boot, when the listeners are compared per target and event type, ' +
      'then every target has exactly the recorded handlers in the recorded order',
    async () => {
      const f = await bootReviewer();
      f.sockets[0].open();
      await f.flush();
      assert.deepEqual(f.listeners(), GOLDEN.listeners);
    },
  );

  it(
    'Scenario: Given the desktop bridge, when the page boots, then the File menu hook is ' +
      'registered exactly once and its handler asks the desktop for a repository',
    async () => {
      const hooks = [];
      let asked = 0;
      const desktop = {
        version: '9.9.9',
        onChooseRepository: handler => hooks.push(handler),
        selectRepository: async () => {
          asked += 1;
          return '';
        },
      };
      const f = await bootReviewer({ desktop });
      assert.equal(hooks.length, 1);
      assert.equal(typeof hooks[0], 'function');
      assert.equal(asked, 0);
      hooks[0]();
      await f.flush();
      assert.equal(asked, 1);
      assert.equal(f.node('runtime-badge').textContent, 'DESKTOP WORKBENCH');
    },
  );
});

describe('Feature: the shell stops before any request when its profile or storage fails', () => {
  it(
    'Scenario: Given a profile whose ready promise rejects, when the page boots, then the ' +
      'status reads Profile unavailable with the reason, and nothing is requested, opened or wired',
    async () => {
      const ready = Promise.reject(new Error('synthetic: profile store offline'));
      ready.catch(() => {});
      const f = await bootReviewer({ profile: { ready } });
      assert.equal(f.node('connection-status').textContent, 'Profile unavailable');
      assert.equal(f.node('run-summary').textContent, 'synthetic: profile store offline');
      assert.deepEqual(f.timeline, []);
      assert.deepEqual(f.registrations, []);
    },
  );

  // Every shell module index.html lists, so a module app.js's MODULES forgets fails here too.
  for (const file of scriptsBeforeApp().filter(name => /^workbench-[a-z-]+\.js$/.test(name))) {
    it(
      `Scenario: Given ${file} did not load, when the page boots, then one visible failure ` +
        'names it, and nothing is requested, opened or wired and no promise is left rejected',
      async () => {
        const { f, reasons } = await capturingRejections(() => bootReviewer({ without: [file] }));
        assert.equal(f.node('connection-status').textContent, 'Unavailable');
        assert.equal(
          f.node('run-summary').textContent,
          `Workbench could not initialize: ${file} did not load. Reload the page.`,
        );
        assert.deepEqual(reasons, []);
        assert.deepEqual(f.timeline, []);
        assert.deepEqual(f.registrations, []);
      },
    );
  }

  it(
    'Scenario: Given ui-kernel.js did not load, when the page boots, then the status lines stay ' +
      'empty, nothing is requested, opened or wired, and the boot rejects with a TypeError',
    async () => {
      const { f, reasons } = await capturingRejections(() =>
        bootReviewer({ beforeShell: window => delete window.ThreatlintKernel }),
      );
      assert.equal(f.node('connection-status').textContent, '');
      assert.equal(f.node('run-summary').textContent, '');
      assert.equal(reasons.length, 1);
      assert.match(String(reasons[0]), /^TypeError: .*ThreatlintKernel/);
      assert.deepEqual(f.errors, []);
      assert.deepEqual(f.timeline, []);
      assert.deepEqual(f.registrations, []);
      assert.equal(f.sockets.length, 0);
    },
  );

  for (const file of scriptsBeforeApp().filter(name => /^workbench-[a-z-]+\.js$/.test(name))) {
    it(
      `Scenario: Given ${file} registered its namespace without its factory, when the page ` +
        'boots, then the status lines stay empty, nothing is requested, opened or wired, and ' +
        'the boot rejects with a TypeError naming the factory',
      async () => {
        const namespace = shellNamespace(file);
        const { f, reasons } = await capturingRejections(() =>
          bootReviewer({
            without: [file],
            beforeShell: window => {
              window[namespace] = Object.freeze({});
            },
          }),
        );
        assert.equal(f.node('connection-status').textContent, '');
        assert.equal(f.node('run-summary').textContent, '');
        assert.equal(reasons.length, 1);
        assert.match(String(reasons[0]), /^TypeError: .*\.create[A-Z]\w* is not a function$/);
        assert.deepEqual(f.errors, []);
        assert.deepEqual(f.timeline, []);
        assert.deepEqual(f.registrations, []);
        assert.equal(f.sockets.length, 0);
      },
    );
  }

  it(
    'Scenario: Given a web profile and a localStorage global that throws, when the page boots, ' +
      'then it boots fully on the profile storage and only the plain-storage clean-up is skipped',
    async () => {
      const f = await bootReviewer({ profile: { id: 'p1' }, localStorageThrows: true });
      assert.deepEqual(f.timeline, [
        ...GOLDEN.requests.slice(0, -1),
        'WS ws://workbench.test/?profile=p1',
      ]);
      assert.equal(f.profileEntries.get('threatlint.last-session.v2'), 's1');
      assert.equal(f.node('toast').classList.contains('error'), false);
    },
  );

  it(
    'Scenario: Given no profile and a localStorage global that throws, when the page boots, ' +
      'then the boot promise rejects with that error before any request, socket or listener',
    async () => {
      const { f, reasons } = await capturingRejections(() =>
        bootReviewer({ localStorageThrows: true }),
      );
      assert.equal(reasons.length, 1);
      assert.equal(reasons[0].message, 'synthetic: browser storage is blocked');
      assert.deepEqual(f.timeline, []);
      assert.deepEqual(f.registrations, []);
    },
  );
});
