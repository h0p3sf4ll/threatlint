'use strict';

/**
 * Self-tests for the shared server-test harness (helpers/workbench.cjs, helpers/socket-run.cjs).
 * Every other server test will stand on these two helpers, so a harness that leaks a directory,
 * hangs on a silent run or touches the developer's ~/.threatlint has to fail here first.
 * Nothing in this file requires ../server.js directly: the harness must do that itself, after it
 * has put the private home in place.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { collectRun, TERMINAL_EVENTS } = require('./helpers/socket-run.cjs');
const {
  startWorkbench,
  offlineIntegrations,
  OFFLINE_INTEGRATIONS,
  DIRECTORY_PREFIX,
} = require('./helpers/workbench.cjs');

// A broken harness is most likely to show up as a hang; fail the test instead of stalling CI.
const SERVER_TEST = { timeout: 60_000 };
const REPORT = '# Threat Model: Synthetic fixture\n\n## Evidence limits\nHarness fixture only.\n';
const REVIEW = {
  action: 'run_pipeline',
  agentIds: ['appsec-threat-modeler'],
  provider: 'lmstudio',
  model: 'harness-fixture',
};
const SOCKET_EVENTS = ['message', 'close', 'error'];

/** The socket surface collectRun uses, with events delivered by the test. */
class FakeSocket extends EventEmitter {
  sent = [];

  terminated = false;

  send(text, done) {
    this.sent.push(JSON.parse(text));
    if (done) done();
  }

  terminate() {
    this.terminated = true;
    this.emit('close');
  }

  deliver(event) {
    this.emit('message', Buffer.from(JSON.stringify(event)));
  }
}

function collectorListeners(socket) {
  return SOCKET_EVENTS.reduce((total, name) => total + socket.listenerCount(name), 0);
}

async function isPending(promise) {
  const settled = promise.then(
    () => false,
    () => false,
  );
  const later = new Promise(resolve => setImmediate(resolve, true));
  return Promise.race([settled, later]);
}

function answeringProvider(calls = []) {
  return async args => {
    calls.push(args);
    args.onEvent({ type: 'text_chunk', text: REPORT });
    return REPORT;
  };
}

/** A model that never answers: its call settles only when the run is aborted. */
function silentProvider(args) {
  return new Promise((_resolve, reject) => {
    const stop = () => reject(new Error('Cancelled'));
    if (args.signal.aborted) stop();
    else args.signal.addEventListener('abort', stop, { once: true });
  });
}

/** Stands in for a test whose teardown the scenario runs (or withholds) itself. */
function manualContext() {
  const hooks = [];
  return {
    after: hook => hooks.push(hook),
    async finish() {
      for (const hook of hooks.splice(0)) await hook();
    },
  };
}

function types(events) {
  return events.map(event => event.type);
}

describe('Feature: socket run collector', () => {
  it('Scenario: Given the terminal table, when a test tries to edit it, then it cannot', () => {
    assert.deepEqual(Object.keys(TERMINAL_EVENTS).sort(), [
      'chat',
      'run_avit_batch',
      'run_pipeline',
      'run_scanner_batch',
    ]);
    assert.throws(() => {
      TERMINAL_EVENTS.avit_batch_attach = ['avit_batch_replay'];
    }, TypeError);
    for (const terminal of Object.values(TERMINAL_EVENTS)) {
      assert.throws(() => terminal.push('progress'), TypeError);
    }
  });

  for (const [action, terminal] of Object.entries(TERMINAL_EVENTS)) {
    for (const type of terminal) {
      it(`Scenario: Given ${action}, when ${type} arrives, then the run resolves`, async () => {
        const socket = new FakeSocket();
        const run = collectRun(socket, { action, tool: 'fixture' }, { timeoutMs: 5_000 });
        socket.deliver({ type: 'progress', step: 1 });
        assert.equal(await isPending(run), true, 'a progress event must not end the run');

        socket.deliver({ type, step: 2 });

        assert.deepEqual(await run, [
          { type: 'progress', step: 1 },
          { type, step: 2 },
        ]);
        assert.deepEqual(socket.sent, [{ action, tool: 'fixture' }]);
        assert.equal(collectorListeners(socket), 0, 'the collector removes its listeners');
        assert.equal(socket.terminated, false, 'a finished run leaves the socket open');
      });
    }

    it(
      `Scenario: Given ${action}, when another action ends, ` + 'then the run keeps waiting',
      async () => {
        const foreign = [...new Set(Object.values(TERMINAL_EVENTS).flat())].filter(
          type => !terminal.includes(type),
        );
        assert.ok(foreign.length > 0, 'every action has at least one foreign terminal event');
        const socket = new FakeSocket();
        const run = collectRun(socket, { action }, { timeoutMs: 5_000 });

        for (const type of foreign) socket.deliver({ type });

        assert.equal(await isPending(run), true);
        socket.deliver({ type: terminal[0] });
        assert.deepEqual(types(await run), [...foreign, terminal[0]]);
      },
    );
  }

  it(
    'Scenario: Given a run with no terminal event, when the deadline passes, then it rejects ' +
      'naming the action and the last event',
    async () => {
      const socket = new FakeSocket();
      const run = collectRun(socket, { action: 'chat' }, { timeoutMs: 40 });
      socket.deliver({ type: 'chat_start' });
      // A bare 'error' belongs to a review on the same connection, never to the chat.
      socket.deliver({ type: 'error', message: 'A pipeline is already running' });

      await assert.rejects(run, error => {
        assert.equal(error.message, 'chat did not finish within 40 ms; last event: error');
        assert.equal(error.action, 'chat');
        assert.deepEqual(types(error.events), ['chat_start', 'error']);
        return true;
      });
      assert.equal(
        socket.terminated,
        true,
        'the socket is dropped so the Workbench aborts the run',
      );
      assert.equal(collectorListeners(socket), 0);
    },
  );

  it(
    'Scenario: Given a silent Workbench, when the deadline passes, ' + 'then no event is named',
    async () => {
      const socket = new FakeSocket();

      const run = collectRun(socket, { action: 'run_pipeline' }, { timeoutMs: 40 });

      await assert.rejects(run, {
        message: 'run_pipeline did not finish within 40 ms; last event: none',
      });
      assert.equal(collectorListeners(socket), 0);
    },
  );

  it(
    'Scenario: Given an event without a type, when the deadline passes, ' + 'then it is quoted',
    async () => {
      const socket = new FakeSocket();
      const run = collectRun(socket, { action: 'run_avit_batch' }, { timeoutMs: 40 });

      socket.deliver({ accepted: true });

      await assert.rejects(run, {
        message: 'run_avit_batch did not finish within 40 ms; last event: {"accepted":true}',
      });
    },
  );

  it(
    'Scenario: Given a run in progress, when the connection closes, ' + 'then it rejects at once',
    async () => {
      const socket = new FakeSocket();
      const run = collectRun(socket, { action: 'run_scanner_batch' }, { timeoutMs: 5_000 });
      socket.deliver({ type: 'scanner_batch_start' });

      socket.emit('close');

      await assert.rejects(run, {
        message:
          'run_scanner_batch lost its connection before a terminal event; ' +
          'last event: scanner_batch_start',
      });
      assert.equal(collectorListeners(socket), 0);
      assert.equal(socket.terminated, false, 'only the deadline terminates the socket');
    },
  );

  it('Scenario: Given a run in progress, when the connection errors, then it rejects', async () => {
    const socket = new FakeSocket();
    const run = collectRun(socket, { action: 'chat' }, { timeoutMs: 5_000 });

    socket.emit('error', new Error('synthetic reset'));

    await assert.rejects(run, {
      message: 'chat failed on a connection error (synthetic reset); last event: none',
    });
    assert.equal(collectorListeners(socket), 0);
  });

  it('Scenario: Given a socket that cannot send, when a run starts, then it rejects', async () => {
    const refusing = new FakeSocket();
    refusing.send = (_text, done) => done(new Error('WebSocket is not open'));
    const throwing = new FakeSocket();
    throwing.send = () => {
      throw new Error('WebSocket is connecting');
    };

    for (const [socket, reason] of [
      [refusing, 'not open'],
      [throwing, 'connecting'],
    ]) {
      const run = collectRun(socket, { action: 'run_pipeline' }, { timeoutMs: 5_000 });
      await assert.rejects(run, {
        message: `run_pipeline could not be sent (WebSocket is ${reason}); last event: none`,
      });
      assert.equal(collectorListeners(socket), 0);
    }
  });

  it(
    'Scenario: Given a frame that is not JSON, when it arrives, ' + 'then the run rejects',
    async () => {
      const socket = new FakeSocket();
      const run = collectRun(socket, { action: 'run_pipeline' }, { timeoutMs: 5_000 });
      socket.deliver({ type: 'pipeline_start' });

      socket.emit('message', Buffer.from('<html>proxy error</html>'));

      await assert.rejects(run, {
        message: 'run_pipeline received a frame that is not JSON; last event: pipeline_start',
      });
      assert.equal(collectorListeners(socket), 0);
    },
  );

  it(
    'Scenario: Given an onEvent callback, when events arrive, ' + 'then it sees each in order',
    async () => {
      const socket = new FakeSocket();
      const seen = [];
      const run = collectRun(
        socket,
        { action: 'run_pipeline' },
        {
          timeoutMs: 5_000,
          onEvent: event => seen.push(event.type),
        },
      );

      socket.deliver({ type: 'pipeline_start' });
      socket.deliver({ type: 'agent_start' });
      socket.deliver({ type: 'pipeline_complete' });
      // Sent after the run ended: a collector that kept its listener would still record it.
      socket.deliver({ type: 'late' });

      assert.deepEqual(types(await run), ['pipeline_start', 'agent_start', 'pipeline_complete']);
      assert.deepEqual(seen, ['pipeline_start', 'agent_start', 'pipeline_complete']);
    },
  );

  it(
    'Scenario: Given an onEvent callback that throws, when an event arrives, then the run ' +
      'rejects with that error',
    async () => {
      const socket = new FakeSocket();
      const run = collectRun(
        socket,
        { action: 'run_pipeline' },
        {
          timeoutMs: 5_000,
          onEvent: () => assert.fail('assertion inside onEvent'),
        },
      );

      socket.deliver({ type: 'pipeline_start' });

      await assert.rejects(run, { name: 'AssertionError', message: 'assertion inside onEvent' });
      assert.equal(collectorListeners(socket), 0);
    },
  );

  it(
    'Scenario: Given an action outside the table, when a run starts, ' + 'then nothing is sent',
    async () => {
      for (const payload of [{ action: 'avit_batch_attach' }, { action: 'constructor' }, null]) {
        const socket = new FakeSocket();

        await assert.rejects(
          collectRun(socket, payload),
          /No terminal events are known for action/,
        );

        assert.deepEqual(socket.sent, []);
        assert.equal(collectorListeners(socket), 0);
      }
    },
  );

  it(
    'Scenario: Given a terminal override, when its event arrives, ' + 'then the run resolves',
    async () => {
      const socket = new FakeSocket();
      const options = { terminal: ['avit_batch_replay'], timeoutMs: 5_000 };
      const run = collectRun(socket, { action: 'avit_batch_attach' }, options);

      socket.deliver({ type: 'avit_batch_replay', events: [] });

      assert.deepEqual(types(await run), ['avit_batch_replay']);
    },
  );

  it(
    'Scenario: Given unusable options, when a run starts, ' + 'then it rejects before sending',
    async () => {
      const invalid = [
        [{ terminal: [] }, /terminal must be a non-empty list/],
        [{ terminal: 'error' }, /terminal must be a non-empty list/],
        [{ timeoutMs: 0 }, /timeoutMs must be a positive number/],
        [{ timeoutMs: Number.NaN }, /timeoutMs must be a positive number/],
      ];
      for (const [options, expected] of invalid) {
        const socket = new FakeSocket();

        await assert.rejects(collectRun(socket, { action: 'run_pipeline' }, options), expected);

        assert.deepEqual(socket.sent, []);
        assert.equal(collectorListeners(socket), 0);
      }
    },
  );
});

describe('Feature: Workbench test harness runs reviews without a model', () => {
  it(
    'Scenario: Given a fake provider, when a review runs, then every event up to completion ' +
      'is returned',
    SERVER_TEST,
    async t => {
      const calls = [];
      const harness = await startWorkbench(t, { runProvider: answeringProvider(calls) });
      const { sessionId, repoPath } = await harness.createWorkspace('paddock-api', {
        'src/app.py': 'print("synthetic")\n',
      });
      const socket = await harness.connect();
      const seen = [];

      const events = await harness.run(
        socket,
        { ...REVIEW, sessionId },
        {
          onEvent: event => seen.push(event.type),
        },
      );

      assert.deepEqual(events.at(-1), { type: 'pipeline_complete', status: 'complete' });
      assert.equal(events.filter(event => event.type === 'pipeline_complete').length, 1);
      for (const type of ['pipeline_start', 'agent_start', 'text_chunk', 'agent_complete']) {
        assert.ok(types(events).includes(type), `${type} is collected`);
      }
      assert.deepEqual(seen, types(events));
      assert.equal(socket.listenerCount('message'), 0, 'the collector removes its listener');
      assert.equal(calls.length, 1);
      assert.equal(calls[0].purpose, 'review');
      assert.equal(calls[0].repoPath, repoPath);
      assert.ok(fs.existsSync(path.join(repoPath, 'src', 'app.py')));
      const reports = await harness.api(`/api/session/${sessionId}/reports`);
      assert.equal(reports.body.length, 1);
      const history = fs.readFileSync(path.join(harness.storage, 'sessions.json'), 'utf8');
      assert.ok(history.includes(sessionId), 'history is kept in the private storage directory');
    },
  );

  it(
    'Scenario: Given a running review, when it is cancelled, ' + 'then the run ends as cancelled',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t, { runProvider: silentProvider });
      const { sessionId } = await harness.createWorkspace('paddock-api');
      const socket = await harness.connect();

      const events = await harness.run(
        socket,
        { ...REVIEW, sessionId },
        {
          onEvent: event => {
            if (event.type === 'agent_start') socket.send(JSON.stringify({ action: 'cancel' }));
          },
        },
      );

      assert.deepEqual(events.at(-1), { type: 'pipeline_complete', status: 'cancelled' });
      assert.ok(types(events).includes('cancelled'));
      assert.equal(types(events).includes('agent_complete'), false);
      const reports = await harness.api(`/api/session/${sessionId}/reports`);
      assert.deepEqual(reports.body, [], 'a cancelled review saves no report');
    },
  );

  it(
    'Scenario: Given a provider that never answers, when the deadline passes, then the run ' +
      'rejects and teardown still completes',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t, { runProvider: silentProvider });
      const { sessionId } = await harness.createWorkspace('paddock-api');
      const socket = await harness.connect();

      const run = harness.run(socket, { ...REVIEW, sessionId }, { timeoutMs: 300 });

      await assert.rejects(run, error => {
        // How far the review got in 300 ms depends on the machine; the message must match it.
        const last = error.events.at(-1)?.type ?? 'none';
        assert.equal(
          error.message,
          `run_pipeline did not finish within 300 ms; last event: ${last}`,
        );
        assert.equal(error.action, 'run_pipeline');
        assert.equal(types(error.events).includes('pipeline_complete'), false);
        return true;
      });
      assert.equal(socket.listenerCount('message'), 0);
      assert.notEqual(socket.readyState, 1, 'the socket is terminated at the deadline');
      // The same harness stays usable: a fresh connection can still reach the Workbench.
      const again = await harness.connect();
      const refused = await harness.run(again, { ...REVIEW, sessionId, sessionIds: [] });
      assert.equal(refused.at(-1).type, 'error');
    },
  );

  it(
    'Scenario: Given several workspaces, when one run reviews them, ' + 'then each is a target',
    SERVER_TEST,
    async t => {
      const calls = [];
      const harness = await startWorkbench(t, { runProvider: answeringProvider(calls) });
      const first = await harness.createWorkspace('paddock-api');
      const second = await harness.createWorkspace('telemetry-worker');
      const sessionIds = [first.sessionId, second.sessionId];
      const socket = await harness.connect();
      const payload = { ...REVIEW, sessionId: first.sessionId, sessionIds };

      const events = await harness.run(socket, payload);

      const targets = events.filter(event => event.type === 'pipeline_target');
      assert.deepEqual(
        targets.map(event => [event.index, event.total, event.sessionId]),
        [
          [0, 2, first.sessionId],
          [1, 2, second.sessionId],
        ],
      );
      assert.deepEqual(events.at(-1), {
        type: 'pipeline_complete',
        status: 'complete',
        targets: sessionIds.map(sessionId => ({ sessionId, status: 'complete' })),
      });
      assert.deepEqual(
        calls.map(call => call.repoPath),
        [first.repoPath, second.repoPath],
      );
      for (const sessionId of sessionIds) {
        const reports = await harness.api(`/api/session/${sessionId}/reports`);
        assert.equal(reports.body.length, 1, 'one report per workspace');
      }
    },
  );

  it(
    'Scenario: Given a workspace that cannot start, when several are reviewed, then the run ' +
      'is not reported complete',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t, { runProvider: answeringProvider() });
      const { sessionId } = await harness.createWorkspace('paddock-api');
      const socket = await harness.connect();
      const sessionIds = [sessionId, 'missing-workspace'];

      const events = await harness.run(socket, { ...REVIEW, sessionId, sessionIds });

      assert.equal(events.at(-1).type, 'pipeline_complete');
      assert.equal(events.at(-1).status, 'error');
      assert.deepEqual(
        events.at(-1).targets.map(target => target.status),
        ['complete', 'error'],
      );
      const failed = events.filter(event => event.type === 'pipeline_target_error');
      assert.deepEqual(
        failed.map(event => event.sessionId),
        ['missing-workspace'],
      );
    },
  );

  it(
    'Scenario: Given the live protocol, when each action ends, then the table names its ' +
      'terminal event',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t, {
        runProvider: async args => (args.purpose === 'chat' ? 'A synthetic answer.' : REPORT),
      });
      const { sessionId } = await harness.createWorkspace('paddock-api');
      const chat = { action: 'chat', provider: 'lmstudio', lmstudioModel: 'fixture', sessionId };
      const socket = await harness.connect();
      const last = async payload => (await harness.run(socket, payload)).at(-1);

      const answered = await last({ ...chat, question: 'What does this repository do?' });
      const unanswered = await last({ ...chat, question: '' });
      const refusedReview = await last({ ...REVIEW, sessionId, sessionIds: [] });
      const refusedScanner = await last({ action: 'run_scanner_batch', tool: 'no-such-scanner' });
      const refusedTriage = await last({ action: 'run_avit_batch', avits: '' });

      assert.equal(answered.type, 'chat_complete');
      assert.equal(answered.message.content, 'A synthetic answer.');
      assert.equal(unanswered.type, 'chat_error');
      assert.equal(refusedReview.type, 'error');
      assert.match(refusedReview.message, /distinct workspaces/);
      assert.equal(refusedScanner.type, 'scanner_batch_error');
      assert.equal(refusedTriage.type, 'avit_batch_error');
      assert.equal(socket.listenerCount('message'), 0);
    },
  );
});

describe('Feature: Workbench test harness HTTP client', () => {
  it(
    'Scenario: Given a started Workbench, when api() posts and reads, ' + 'then JSON round-trips',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t);
      const repoPath = path.join(harness.root, 'round-trip');
      fs.mkdirSync(repoPath);

      const created = await harness.api('/api/session/local', { repoPath });
      const reopened = await harness.api('/api/session/local', { repoPath });
      const reports = await harness.api(`/api/session/${created.body.sessionId}/reports`);

      assert.equal(created.status, 200);
      assert.equal(created.body.repoPath, fs.realpathSync(repoPath));
      assert.equal(reopened.body.sessionId, created.body.sessionId, 'state persists between calls');
      assert.deepEqual(reports, { status: 200, body: [], headers: reports.headers });
      assert.match(harness.base, /^http:\/\/127\.0\.0\.1:\d+$/);
      assert.equal(harness.workbench.server.address().address, '127.0.0.1');
    },
  );

  it(
    'Scenario: Given a request the Workbench refuses, when api() returns, then the status ' +
      'and error body are kept',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t);
      const repoPath = harness.root;
      const untrusted = { Origin: 'https://untrusted.example' };

      const unknown = await harness.api('/api/no-such-route');
      const absent = path.join(repoPath, 'no-such-directory');
      const missing = await harness.api('/api/session/local', { repoPath: absent });
      const crossOrigin = await harness.api('/api/session/local', { repoPath }, untrusted);
      const removed = await harness.request('DELETE', '/api/session/unknown/reports/unknown');

      assert.deepEqual([unknown.status, unknown.body], [404, { error: 'Unknown API route' }]);
      assert.equal(missing.status, 400);
      assert.equal(typeof missing.body.error, 'string');
      assert.equal(crossOrigin.status, 403, 'the headers argument reaches the Workbench');
      assert.ok(removed.status >= 400, 'request() sends methods api() does not');
      assert.notDeepEqual(removed.body, unknown.body, 'DELETE reaches its own route');
    },
  );

  it(
    'Scenario: Given a page that is not JSON, when api() reads it, ' + 'then the text is returned',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t);

      const page = await harness.api('/');

      assert.equal(page.status, 200);
      assert.equal(typeof page.body, 'string');
      assert.match(page.body, /<html/i);
    },
  );

  it(
    'Scenario: Given a cross-origin page, when it opens a socket, ' + 'then connect() rejects',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t);

      const trusted = await harness.connect();
      const untrusted = harness.connect({ origin: 'https://untrusted.example' });

      assert.equal(trusted.readyState, 1);
      // The Workbench answers 403 and drops the connection; which of the two the client reports
      // first depends on the platform.
      await assert.rejects(untrusted, /403|socket hang up|ECONNRESET/);
    },
  );
});

describe('Feature: Workbench test harness fails closed on external calls', () => {
  it(
    'Scenario: Given no runProvider, when a review runs, ' + 'then no model is called',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t, { runProvider: undefined });
      const { sessionId } = await harness.createWorkspace('paddock-api');
      const socket = await harness.connect();

      const events = await harness.run(socket, { ...REVIEW, sessionId });

      const failure = events.find(event => event.type === 'agent_error');
      assert.match(failure.message, /makes no model calls: pass a runProvider fake/);
      assert.deepEqual(events.at(-1), { type: 'pipeline_complete', status: 'error' });
    },
  );

  it(
    'Scenario: Given no Semgrep fake, when Finding Review is requested, then Semgrep counts ' +
      'as not installed on every machine',
    SERVER_TEST,
    async t => {
      const calls = [];
      const harness = await startWorkbench(t, { runProvider: answeringProvider(calls) });
      const { sessionId } = await harness.createWorkspace('paddock-api');
      const socket = await harness.connect();
      const payload = { ...REVIEW, sessionId, agentIds: ['appsec-findings-reviewer'] };

      const events = await harness.run(socket, payload);

      assert.equal(events.at(-1).type, 'error');
      assert.match(events.at(-1).message, /Install Semgrep CLI/);
      assert.deepEqual(calls, []);
    },
  );

  it(
    'Scenario: Given a Semgrep fake, when Finding Review is requested, ' + 'then the fake wins',
    SERVER_TEST,
    async t => {
      const harness = await startWorkbench(t, {
        runProvider: answeringProvider(),
        integrations: { semgrepVersion: async () => '1.99.0' },
      });
      const { sessionId } = await harness.createWorkspace('paddock-api');
      const socket = await harness.connect();
      const payload = { ...REVIEW, sessionId, agentIds: ['appsec-findings-reviewer'] };

      const events = await harness.run(socket, payload);

      assert.deepEqual(events.at(-1), { type: 'pipeline_complete', status: 'complete' });
    },
  );

  it(
    'Scenario: Given the offline integrations, when a test adds a fake, then the other ' +
      'refusals stay in place',
    async () => {
      const fetchImpl = async () => ({ ok: true });

      const merged = offlineIntegrations({ fetchImpl });

      assert.equal(merged.fetchImpl, fetchImpl);
      assert.equal(merged.threatlintCli, OFFLINE_INTEGRATIONS.threatlintCli);
      assert.equal(await merged.semgrepVersion(), null);
      await assert.rejects(
        merged.threatlintCli(['avit', 'resolve']),
        /runs no CLI \(avit resolve\)/,
      );
      const refused = OFFLINE_INTEGRATIONS.fetchImpl('https://example.invalid/api');
      await assert.rejects(refused, /makes no network calls \(https:\/\/example\.invalid\/api\)/);
      assert.ok(Object.isFrozen(OFFLINE_INTEGRATIONS));
    },
  );
});

describe('Feature: Workbench test harness covers every probe the page makes at load', () => {
  it(
    'Scenario: Given no credentialSources fake, when GET /api/config runs, then providers is ' +
      'empty and no child process starts',
    SERVER_TEST,
    async t => {
      const guard = require('./helpers/no-child-process.cjs');
      const harness = await startWorkbench(t);
      const before = guard.calls.length;

      const config = await harness.api('/api/config');

      assert.equal(config.status, 200);
      assert.deepEqual(config.body.providers, {});
      assert.equal(config.body.semgrep, null);
      assert.deepEqual(guard.calls.slice(before), []);
    },
  );

  it(
    'Scenario: Given no semgrepEngineStatus fake, when GET /api/semgrep/engine runs, then the ' +
      'request fails with the harness refusal and no Python process starts',
    SERVER_TEST,
    async t => {
      const guard = require('./helpers/no-child-process.cjs');
      const harness = await startWorkbench(t);
      const before = guard.calls.length;

      const engine = await harness.api('/api/semgrep/engine');

      assert.equal(engine.status, 400);
      assert.deepEqual(engine.body, {
        error:
          'The test harness runs no Semgrep engine probe: pass integrations.semgrepEngineStatus',
      });
      assert.deepEqual(guard.calls.slice(before), []);
    },
  );

  it(
    'Scenario: Given no sidekickCli fake, when GET /api/sidekick/loadouts and ' +
      '/api/sidekick/actions run, then each fails with the harness refusal and no Python ' +
      'process starts, not even the interpreter probe',
    SERVER_TEST,
    async t => {
      const guard = require('./helpers/no-child-process.cjs');
      const harness = await startWorkbench(t);
      const before = guard.calls.length;

      const loadouts = await harness.api('/api/sidekick/loadouts');
      const actions = await harness.api('/api/sidekick/actions');

      assert.equal(loadouts.status, 400);
      assert.deepEqual(loadouts.body, {
        error:
          'The test harness runs no Sidekick CLI (sidekick loadouts): pass ' +
          'integrations.sidekickCli',
      });
      assert.equal(actions.status, 400);
      assert.match(actions.body.error, /runs no Sidekick CLI \(sidekick actions --limit 200\)/);
      assert.deepEqual(guard.calls.slice(before), []);
    },
  );

  it(
    'Scenario: Given no convertToPdf fake, when a report is saved, then a PDF-signed stand-in ' +
      'is written and no Python process starts',
    SERVER_TEST,
    async t => {
      const guard = require('./helpers/no-child-process.cjs');
      const harness = await startWorkbench(t);
      const { sessionId } = await harness.createWorkspace('paddock-api');
      const before = guard.calls.length;

      const report = await harness.workbench.generateReport(
        'appsec-threat-modeler',
        REPORT,
        sessionId,
      );

      assert.equal(fs.readFileSync(report.pdfPath, 'utf8'), '%PDF-test');
      assert.deepEqual(guard.calls.slice(before), []);
    },
  );
});

describe('Feature: Workbench test harness keeps to a private home', () => {
  const SERVICENOW = [
    'THREATLINT_SNOW_INSTANCE',
    'THREATLINT_SNOW_CLIENT_ID',
    'THREATLINT_SNOW_CLIENT_SECRET',
  ];

  it(
    'Scenario: Given a started Workbench, when settings are saved, then they land in the ' +
      'private home',
    SERVER_TEST,
    async t => {
      const outside = process.env.THREATLINT_HOME;
      const scrubbed = Object.fromEntries(SERVICENOW.map(name => [name, undefined]));
      const harness = await startWorkbench(t, {
        env: scrubbed,
        // A save first gets an OAuth token from the instance.
        integrations: { fetchImpl: async () => Response.json({ access_token: 'fixture-token' }) },
      });
      const file = path.join(harness.home, 'servicenow.json');

      const before = await harness.api('/api/servicenow/settings');

      assert.notEqual(harness.home, outside);
      assert.equal(process.env.THREATLINT_HOME, harness.home);
      assert.equal(path.dirname(harness.home), harness.root);
      assert.equal(path.dirname(harness.storage), harness.root);
      assert.equal(before.body.path, file, 'the Workbench reads settings from the private home');
      assert.deepEqual([before.body.instance, before.body.hasSecret], ['', false], 'a new home');
      // Only reached once the read above proved where a write would go.
      const saved = await harness.api('/api/servicenow/settings', {
        instance: 'https://fixture.service-now.com',
        clientId: 'synthetic-client',
        clientSecret: 'synthetic-secret-not-real',
      });
      assert.equal(saved.status, 200);
      assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).clientId, 'synthetic-client');
      assert.equal(harness.workbench.store.directory, harness.storage);
    },
  );

  it(
    "Scenario: Given the developer's GitHub App in the environment, when a Workbench starts, " +
      'then it sees no App, and the variables are back after it closes',
    SERVER_TEST,
    async t => {
      const app = {
        THREATLINT_GITHUB_APP_ID: '1',
        THREATLINT_GITHUB_APP_INSTALLATION_ID: '2',
        THREATLINT_GITHUB_APP_PRIVATE_KEY_FILE: path.resolve('synthetic-app.pem'),
        THREATLINT_GITHUB_APP_PRIVATE_KEY: 'synthetic key, not a real one',
        THREATLINT_GITHUB_API_URL: 'https://github.example.test/api/v3',
      };
      const outer = Object.fromEntries(Object.keys(app).map(name => [name, process.env[name]]));
      t.after(() => {
        for (const [name, value] of Object.entries(outer))
          if (value === undefined) delete process.env[name];
          else process.env[name] = value;
      });
      Object.assign(process.env, app);
      const context = manualContext();
      t.after(() => context.finish());

      const harness = await startWorkbench(context);
      const { body } = await harness.api('/api/scm/connections');
      const during = Object.keys(app).filter(name => Object.hasOwn(process.env, name));
      const configFile = require('../lib/github-app.cjs').configPath();
      await context.finish();

      assert.deepEqual(
        body.filter(item => item.source === 'GitHub App'),
        [],
      );
      assert.equal(configFile, path.join(harness.home, 'github-app.json'));
      assert.deepEqual(during, []);
      for (const [name, value] of Object.entries(app)) assert.equal(process.env[name], value);
    },
  );

  it(
    'Scenario: Given extra environment, when the Workbench closes, then every variable is ' +
      'back to its earlier value',
    SERVER_TEST,
    async t => {
      const kept = 'THREATLINT_HARNESS_SELFTEST_KEPT';
      const added = 'THREATLINT_HARNESS_SELFTEST_ADDED';
      process.env[kept] = 'outer';
      t.after(() => delete process.env[kept]);
      const outside = process.env.THREATLINT_HOME;
      const context = manualContext();

      const harness = await startWorkbench(context, {
        env: { [kept]: undefined, [added]: 'inner' },
      });
      const during = [process.env[kept], process.env[added], process.env.THREATLINT_HOME];
      await context.finish();

      assert.deepEqual(during, [undefined, 'inner', harness.home]);
      assert.equal(process.env[kept], 'outer');
      assert.equal(Object.hasOwn(process.env, added), false);
      assert.equal(process.env.THREATLINT_HOME, outside);
    },
  );

  it(
    'Scenario: Given two Workbenches, when the older closes first, then the newer keeps its ' +
      'home',
    SERVER_TEST,
    async t => {
      const outside = process.env.THREATLINT_HOME;
      const older = manualContext();
      const newer = manualContext();
      t.after(() => older.finish());
      t.after(() => newer.finish());
      const first = await startWorkbench(older);
      const second = await startWorkbench(newer);

      await older.finish();
      const afterOlder = process.env.THREATLINT_HOME;
      const settings = await second.api('/api/servicenow/settings');
      await newer.finish();

      assert.equal(afterOlder, second.home, 'a live Workbench never loses its private home');
      assert.equal(settings.body.path, path.join(second.home, 'servicenow.json'));
      assert.equal(process.env.THREATLINT_HOME, outside);
      assert.equal(fs.existsSync(first.root), false);
      assert.equal(fs.existsSync(second.root), false);
    },
  );
});

describe('Feature: Workbench test harness teardown', () => {
  it(
    'Scenario: Given a test that used the harness, when it ends, then no temporary directory, ' +
      'socket or listener is left',
    SERVER_TEST,
    async t => {
      const outside = process.env.THREATLINT_HOME;
      let harness;
      let socket;

      const inside =
        'Scenario: Given a test, when it uses the harness, then the Workbench serves it';
      await t.test(inside, async inner => {
        harness = await startWorkbench(inner, { runProvider: answeringProvider() });
        const { sessionId } = await harness.createWorkspace('paddock-api');
        socket = await harness.connect();
        await harness.run(socket, { ...REVIEW, sessionId });
        assert.ok(fs.existsSync(path.join(harness.storage, 'reports', sessionId)));
        assert.ok(path.basename(harness.root).startsWith(DIRECTORY_PREFIX));
      });

      assert.equal(fs.existsSync(harness.root), false, 'the temporary directory is removed');
      assert.equal(process.env.THREATLINT_HOME, outside, 'THREATLINT_HOME is restored');
      assert.equal(harness.workbench.server.listening, false, 'the Workbench is closed');
      assert.notEqual(socket.readyState, 1, 'the socket is closed');
      await assert.rejects(harness.api('/api/scanners'), 'nothing answers on the old port');
    },
  );

  it(
    'Scenario: Given a teardown that never runs, when the same check looks, then it finds ' +
      'the leftovers',
    SERVER_TEST,
    async t => {
      const context = manualContext();
      t.after(() => context.finish());
      const outside = process.env.THREATLINT_HOME;
      const harness = await startWorkbench(context);
      const socket = await harness.connect();

      // The checks of the scenario above, against a harness whose teardown was withheld.
      const leftovers = {
        directory: fs.existsSync(harness.root),
        home: process.env.THREATLINT_HOME !== outside,
        listening: harness.workbench.server.listening,
        socket: socket.readyState === 1,
      };
      await context.finish();

      assert.deepEqual(leftovers, { directory: true, home: true, listening: true, socket: true });
      assert.equal(fs.existsSync(harness.root), false, 'the registered hook is what removes it');
    },
  );

  it(
    'Scenario: Given a suite that owns the Workbench, when it closes twice, then the second ' +
      'close is harmless',
    SERVER_TEST,
    async () => {
      const outside = process.env.THREATLINT_HOME;
      const harness = await startWorkbench(null);
      assert.equal((await harness.api('/api/scanners')).status, 200);

      await harness.close();
      await harness.close();

      assert.equal(fs.existsSync(harness.root), false);
      assert.equal(process.env.THREATLINT_HOME, outside);
    },
  );

  it(
    'Scenario: Given a Workbench that cannot start, when startWorkbench rejects, then ' +
      'nothing is left behind',
    SERVER_TEST,
    async t => {
      const outside = process.env.THREATLINT_HOME;
      const created = [];
      const makeDirectory = fs.mkdtempSync;
      t.mock.method(fs, 'mkdtempSync', (...args) => {
        const directory = makeDirectory(...args);
        created.push(directory);
        return directory;
      });
      const integrations = {
        get fetchImpl() {
          throw new Error('synthetic start-up failure');
        },
      };

      await assert.rejects(startWorkbench(t, { integrations }), /synthetic start-up failure/);

      const roots = created.filter(item => path.basename(item).startsWith(DIRECTORY_PREFIX));
      assert.equal(roots.length, 1, 'the failure happened after the directory was created');
      assert.equal(fs.existsSync(roots[0]), false);
      assert.equal(process.env.THREATLINT_HOME, outside);
    },
  );

  it(
    'Scenario: Given a misused harness, when it is called, then it refuses before creating ' +
      'anything',
    async t => {
      const created = [];
      const makeDirectory = fs.mkdtempSync;
      t.mock.method(fs, 'mkdtempSync', (...args) => {
        const directory = makeDirectory(...args);
        created.push(directory);
        return directory;
      });

      await assert.rejects(startWorkbench({ runProvider: answeringProvider() }), /test context/);
      await assert.rejects(startWorkbench(t, { storageDir: os.tmpdir() }), /storageDir belongs/);

      assert.deepEqual(created, []);
    },
  );
});

describe('Feature: Workbench test harness never touches the developer home', () => {
  // The default Workbench that require('../server.js') builds keeps state on disk whenever the
  // process is not a node --test worker (the browser smoke scripts, for one). A child process with
  // a decoy home directory shows where that state goes, without going near the real ~/.threatlint.
  const CHILD = `
    const fs = require('node:fs');
    const [mode, helper, server] = process.argv.slice(-3);
    (async () => {
      const seen = {};
      if (mode === 'harness') {
        const hooks = [];
        const harness = await require(helper).startWorkbench({ after: hook => hooks.push(hook) });
        seen.root = harness.root;
        seen.defaultState = require(server).store.directory;
        seen.settings = (await harness.api('/api/servicenow/settings')).body.path;
        for (const hook of hooks) await hook();
        seen.removed = !fs.existsSync(harness.root);
      } else {
        seen.defaultState = require(server).store.directory;
      }
      process.stdout.write(JSON.stringify(seen));
    })().catch(error => {
      console.error(error);
      process.exitCode = 1;
    });
  `;

  function runWithDecoyHome(t, mode) {
    const decoy = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-harness-decoy-'));
    t.after(() => fs.rmSync(decoy, { recursive: true, force: true, maxRetries: 10 }));
    // SHELL: outside node --test the Workbench asks the login shell for PATH on macOS and Linux;
    // the child must not start the developer's shell profile to answer a question about files. It
    // names a file that does not exist in this test's own folder, so the probe fails to start and
    // no program runs; the child-process guard allows that one path for the child and no other.
    const shell = path.join(decoy, 'no-login-shell');
    require('./helpers/no-child-process.cjs').permit([shell]);
    const env = { ...process.env, HOME: decoy, USERPROFILE: decoy, SHELL: shell };
    for (const name of ['NODE_TEST_CONTEXT', 'THREATLINT_HOME', 'THREATLINT_STATE_DIR']) {
      delete env[name];
    }
    const helper = require.resolve('./helpers/workbench.cjs');
    const server = require.resolve('../server.js');
    const child = spawnSync(process.execPath, ['-e', CHILD, '--', mode, helper, server], {
      env,
      encoding: 'utf8',
      timeout: 60_000,
    });
    assert.equal(child.status, 0, `child failed: ${child.stderr || child.error}`);
    return { seen: JSON.parse(child.stdout), saved: path.join(decoy, '.threatlint') };
  }

  it(
    'Scenario: Given a script outside node --test, when it uses the harness, then nothing is ' +
      'written under the home directory',
    SERVER_TEST,
    async t => {
      const { seen, saved } = runWithDecoyHome(t, 'harness');

      assert.equal(fs.existsSync(saved), false, '~/.threatlint is never created');
      assert.equal(path.dirname(seen.defaultState), seen.root, 'the default Workbench too');
      assert.equal(path.dirname(path.dirname(seen.settings)), seen.root);
      assert.equal(seen.removed, true);
    },
  );

  it(
    'Scenario: Given the same script without the harness, when it requires the server, then ' +
      'the check finds state under the home directory',
    SERVER_TEST,
    async t => {
      // Today's behaviour, pinned as the negative control: requiring server.js is enough to create
      // ~/.threatlint/workbench. The harness exists so that no test depends on avoiding this by hand.
      const { seen, saved } = runWithDecoyHome(t, 'direct');

      assert.equal(fs.existsSync(saved), true);
      const expected = fs.realpathSync(path.join(saved, 'workbench'));
      assert.equal(fs.realpathSync(seen.defaultState), expected);
    },
  );
});
