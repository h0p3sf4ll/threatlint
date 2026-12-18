'use strict';

/**
 * Feature: the Workbench page lists, retries and discards kept reviews over the WebSocket (lib/socket.cjs).
 *
 * Each scenario starts a Workbench on a loopback port (helpers/workbench.cjs) whose only CLI is a scripted
 * `avit resolve` (and `setup --check` where a run is started), and keeps one review in the Workbench storage
 * with pending-writebacks.cjs before the page connects. A retry reaches the page that asked for it and every
 * page that watches the ServiceNow review sets (avit_runs_attach), and runs beside a set in progress.
 */
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { startWorkbench } = require('./helpers/workbench.cjs');
const { createPendingWritebacks } = require('../lib/pending-writebacks.cjs');

const SERVER_TEST = { timeout: 60_000 };
const ID = 'AVIT0000001';
const PROFILE = 'fixture-profile';
const INSTANCE = 'https://fixture.service-now.com';
const URL = `${INSTANCE}/nav_to.do?uri=sn_vul_app_vulnerable_item.do`;
const FP_RESOLVED = '  ✓ Attached report.pdf\n  ✓ Closed as false positive\n';
const DONE = 'Report attached to the AVIT in ServiceNow (not kept locally)';
const NAME = `${ID}-threatlint-fp-review-20261201T090000123456Z.pdf`;
const SERVICENOW = {
  instance: INSTANCE,
  clientId: 'synthetic-client',
  clientSecret: 'synthetic-secret',
};
const MISSING =
  'This kept review is no longer available: it was already updated, discarded, or expired.';
const LIST = { terminal: ['avit_writeback_pending'], timeoutMs: 10_000 };
const RETRY = { terminal: ['avit_writeback_done', 'avit_writeback_error'], timeoutMs: 10_000 };
// How a page follows every ServiceNow review set, and with them every kept-review retry.
const WATCH = { action: 'avit_runs_attach' };
const WATCHING = { terminal: ['avit_runs'] };

function gate() {
  let release;
  const promise = new Promise(resolve => {
    release = resolve;
  });
  return { promise, release };
}

/**
 * A Workbench with one kept false positive and an open page. `cli` answers each CLI call (resolve by default
 * closes the AVIT); `calls` records them.
 */
async function keptOnWorkbench(t, cli = {}) {
  const calls = [];
  const harness = await startWorkbench(t, {
    env: {
      THREATLINT_SNOW_INSTANCE: undefined,
      THREATLINT_SNOW_CLIENT_ID: undefined,
      THREATLINT_SNOW_CLIENT_SECRET: undefined,
    },
    integrations: {
      threatlintCli: async (args, options) => {
        const command = args[0] === 'setup' ? 'setup' : args[1];
        calls.push({ command, args, options });
        if (cli[command]) return cli[command](args, options);
        if (command === 'resolve') return { code: 0, stdout: FP_RESOLVED, stderr: '' };
        throw new Error(`Unexpected fixture command ${args.join(' ')}`);
      },
    },
  });
  const sources = path.join(harness.root, 'sources');
  fs.mkdirSync(sources);
  const mdPath = path.join(sources, 'review.md');
  const pdfPath = path.join(sources, 'review.pdf');
  fs.writeFileSync(mdPath, '# Finding Review\n\n**Disposition**: FALSE POSITIVE\n');
  fs.writeFileSync(pdfPath, '%PDF-1.4 synthetic\n');
  const kept = createPendingWritebacks({ directory: harness.storage }).keep({
    avit: ID,
    mdPath,
    pdfPath,
    disposition: 'FALSE POSITIVE',
    url: URL,
    instance: INSTANCE,
    attachmentName: NAME,
    plan: { tuning: null, codeSecurity: true },
    error: 'AVIT0000001 was not changed: ServiceNow did not respond',
  });
  const folder = path.join(harness.storage, 'pending-writebacks', kept.id);
  const socket = await harness.connect();
  return { harness, socket, kept, folder, calls };
}

describe('Feature: the page lists kept reviews', () => {
  it(
    'Scenario: Given a kept review, when the page asks for the list, then it gets the kept reviews and no retry in progress',
    SERVER_TEST,
    async t => {
      const { harness, socket, kept } = await keptOnWorkbench(t);
      const events = await harness.run(socket, { action: 'avit_writeback_list' }, LIST);
      assert.deepEqual(events, [{ type: 'avit_writeback_pending', items: [kept], retrying: null }]);
    },
  );
});

describe('Feature: the page retries a kept review’s ServiceNow update', () => {
  it(
    'Scenario: Given a kept review, when the page retries it, then it gets the retry steps and avit_writeback_done, and the review is no longer listed',
    SERVER_TEST,
    async t => {
      const { harness, socket, kept, folder, calls } = await keptOnWorkbench(t);
      const events = await harness.run(
        socket,
        {
          action: 'retry_avit_writeback',
          id: kept.id,
          awsProfile: PROFILE,
          servicenow: SERVICENOW,
        },
        RETRY,
      );
      const done = events.at(-1);
      assert.deepEqual(done, {
        at: done.at,
        type: 'avit_writeback_done',
        id: kept.id,
        avit: ID,
        kept: false,
        updated: true,
        stage: 'done',
        result: 'closed',
        detail: DONE,
        outcomeUnknown: false,
      });
      assert.deepEqual(events[0], {
        type: 'avit_writeback_started',
        at: events[0].at,
        id: kept.id,
        avit: ID,
      });
      const steps = events.slice(1, -1);
      assert.ok(steps.length > 1);
      for (const step of steps) {
        assert.equal(step.type, 'avit_item');
        assert.equal(step.avit, ID);
        assert.equal(step.writebackRetry, kept.id);
        assert.equal(step.url, URL);
      }
      assert.equal(steps.at(-1).stage, 'done');
      assert.deepEqual(
        calls.map(call => call.command),
        ['resolve'],
      );
      const { args, options } = calls[0];
      assert.equal(args.includes('--checkout'), false);
      assert.equal(args[args.indexOf('--report') + 1], path.join(folder, 'report.md'));
      assert.equal(args[args.indexOf('--pdf') + 1], path.join(folder, 'report.pdf'));
      assert.equal(args[args.indexOf('--attachment-name') + 1], NAME);
      assert.ok(args.includes('--unless-newer-report'));
      assert.deepEqual(args.slice(-2), ['--aws-profile', PROFILE]);
      assert.equal(options.env.THREATLINT_SNOW_CLIENT_ID, 'synthetic-client');
      // The page's ServiceNow secret goes to the CLI only, never back to the page.
      assert.equal(JSON.stringify(events).includes('synthetic-secret'), false);
      assert.equal(fs.existsSync(folder), false);
      const listed = await harness.run(socket, { action: 'avit_writeback_list' }, LIST);
      assert.deepEqual(listed, [{ type: 'avit_writeback_pending', items: [], retrying: null }]);
    },
  );

  it(
    'Scenario: Given ids that are not kept, when the page retries them, then each gets avit_writeback_error with its id and writeback_missing',
    SERVER_TEST,
    async t => {
      const { harness, socket, calls } = await keptOnWorkbench(t);
      for (const [id, echoed] of [
        ['33333333-3333-4333-8333-333333333333', '33333333-3333-4333-8333-333333333333'],
        ['../pending-writebacks', '../pending-writebacks'],
        [42, null],
        [undefined, null],
      ]) {
        const events = await harness.run(
          socket,
          { action: 'retry_avit_writeback', id, servicenow: SERVICENOW },
          RETRY,
        );
        assert.deepEqual(events, [
          { type: 'avit_writeback_error', id: echoed, code: 'writeback_missing', message: MISSING },
        ]);
      }
      assert.deepEqual(calls, []);
    },
  );

  it(
    'Scenario: Given ServiceNow set to another instance on the page, when the page retries a kept review, then it gets avit_writeback_error with instance_mismatch and nothing runs',
    SERVER_TEST,
    async t => {
      const { harness, socket, kept, calls } = await keptOnWorkbench(t);
      const watcher = await harness.connect();
      await harness.run(watcher, WATCH, WATCHING);
      const seen = [];
      watcher.on('message', raw => seen.push(JSON.parse(raw)));
      const events = await harness.run(
        socket,
        {
          action: 'retry_avit_writeback',
          id: kept.id,
          servicenow: { ...SERVICENOW, instance: 'https://other.service-now.com' },
        },
        RETRY,
      );
      assert.deepEqual(events, [
        {
          type: 'avit_writeback_error',
          id: kept.id,
          code: 'instance_mismatch',
          message:
            'This review was kept for fixture.service-now.com, but ServiceNow is now set to other.service-now.com. Set ServiceNow back to fixture.service-now.com to retry it, or discard it.',
        },
      ]);
      assert.deepEqual(calls, []);
      const listed = await harness.run(socket, { action: 'avit_writeback_list' }, LIST);
      assert.deepEqual(listed, [{ type: 'avit_writeback_pending', items: [kept], retrying: null }]);
      assert.deepEqual(seen, []);
    },
  );

  it(
    'Scenario: Given another watching page, when a page that also watches retries a kept review, then both pages get the started event, the steps and the done event, each once',
    SERVER_TEST,
    async t => {
      const { harness, socket, kept } = await keptOnWorkbench(t);
      await harness.run(socket, WATCH, WATCHING);
      const watcher = await harness.connect();
      await harness.run(watcher, WATCH, WATCHING);
      const followed = new Promise((resolve, reject) => {
        const seen = [];
        watcher.on('message', raw => {
          const event = JSON.parse(raw);
          seen.push(event);
          if (event.type === 'avit_writeback_done') resolve(seen);
        });
        watcher.on('error', reject);
      });
      const events = await harness.run(
        socket,
        { action: 'retry_avit_writeback', id: kept.id, servicenow: SERVICENOW },
        RETRY,
      );
      const seen = await followed;
      assert.deepEqual(seen, events);
      assert.equal(events.filter(event => event.type === 'avit_writeback_started').length, 1);
      assert.equal(events.filter(event => event.type === 'avit_writeback_done').length, 1);
      assert.equal(events.at(-1).updated, true);
    },
  );

  it(
    'Scenario: Given a retry in progress, when the page retries or discards the same review, then both are refused as retry_active and the list names the retry',
    SERVER_TEST,
    async t => {
      const hold = gate();
      let resolving;
      const called = new Promise(resolve => {
        resolving = resolve;
      });
      const { harness, socket, kept, folder } = await keptOnWorkbench(t, {
        resolve: async () => {
          resolving();
          await hold.promise;
          return { code: 0, stdout: FP_RESOLVED, stderr: '' };
        },
      });
      const message = { action: 'retry_avit_writeback', id: kept.id, servicenow: SERVICENOW };
      const first = harness.run(socket, message, RETRY);
      await called;
      const other = await harness.connect();
      const again = await harness.run(other, message, RETRY);
      assert.equal(again.length, 1);
      assert.equal(again[0].type, 'avit_writeback_error');
      assert.equal(again[0].id, kept.id);
      assert.equal(again[0].code, 'retry_active');
      const discarded = await harness.run(
        other,
        { action: 'discard_avit_writeback', id: kept.id },
        LIST,
      );
      assert.deepEqual(
        discarded.map(event => [event.type, event.id, event.code]),
        [
          ['avit_writeback_error', kept.id, 'retry_active'],
          ['avit_writeback_pending', undefined, undefined],
        ],
      );
      assert.deepEqual(discarded[1], {
        type: 'avit_writeback_pending',
        items: [kept],
        retrying: kept.id,
      });
      assert.ok(fs.existsSync(folder));
      hold.release();
      const events = await first;
      assert.equal(events.at(-1).type, 'avit_writeback_done');
      assert.equal(events.at(-1).kept, false);
    },
  );

  it(
    'Scenario: Given a review set in progress, when the page retries a kept review of another AVIT, then the retry runs beside the set and the set goes on',
    SERVER_TEST,
    async t => {
      const hold = gate();
      let checking;
      const checked = new Promise(resolve => {
        checking = resolve;
      });
      const { harness, socket, kept, calls } = await keptOnWorkbench(t, {
        // The set waits in its setup check, so it is active when the retry arrives.
        setup: async () => {
          checking();
          await hold.promise;
          return { code: 0, stdout: '[]', stderr: '' };
        },
      });
      await harness.run(socket, WATCH, WATCHING);
      const set = harness.run(socket, {
        action: 'run_avit_batch',
        avits: 'AVIT0000009',
        provider: 'lmstudio',
        model: 'fixture',
        servicenow: SERVICENOW,
      });
      await checked;
      const other = await harness.connect();
      const events = await harness.run(
        other,
        { action: 'retry_avit_writeback', id: kept.id, servicenow: SERVICENOW },
        RETRY,
      );
      assert.equal(events.at(-1).type, 'avit_writeback_done');
      assert.equal(events.at(-1).updated, true);
      assert.deepEqual(
        calls.map(call => call.command),
        ['setup', 'resolve'],
      );
      const listed = await harness.run(other, { action: 'avit_writeback_list' }, LIST);
      assert.deepEqual(listed, [{ type: 'avit_writeback_pending', items: [], retrying: null }]);
      await harness.run(
        other,
        { action: 'avit_batch_cancel' },
        { terminal: ['avit_batch_cancel_ack'] },
      );
      hold.release();
      const ended = await set;
      assert.ok(ended.some(event => event.type === 'avit_writeback_done'));
      assert.ok(ended.some(event => event.type === 'avit_batch_complete' && event.cancelled));
    },
  );
});

describe('Feature: the page discards a kept review', () => {
  it(
    'Scenario: Given a kept review, when the page discards it, then it gets avit_writeback_discarded and an empty list, and a second discard is missing',
    SERVER_TEST,
    async t => {
      const { harness, socket, kept, folder, calls } = await keptOnWorkbench(t);
      // Another attached page hears of the discard too, so it drops the review from its list.
      const watcher = await harness.connect();
      await harness.run(watcher, WATCH, WATCHING);
      const heard = new Promise((resolve, reject) => {
        watcher.on('message', raw => resolve([JSON.parse(raw)]));
        watcher.on('error', reject);
      });
      const message = { action: 'discard_avit_writeback', id: kept.id };
      const events = await harness.run(socket, message, LIST);
      const seen = await heard;
      assert.deepEqual(
        events.map(({ at, ...event }) => event),
        [
          { type: 'avit_writeback_discarded', id: kept.id },
          { type: 'avit_writeback_pending', items: [], retrying: null },
        ],
      );
      assert.match(events[0].at, /^\d{4}-\d{2}-\d{2}T/);
      assert.deepEqual(
        seen.map(({ at, ...event }) => event),
        [{ type: 'avit_writeback_discarded', id: kept.id }],
      );
      assert.equal(fs.existsSync(folder), false);
      const again = await harness.run(socket, message, LIST);
      assert.deepEqual(again, [
        { type: 'avit_writeback_error', id: kept.id, code: 'writeback_missing', message: MISSING },
        { type: 'avit_writeback_pending', items: [], retrying: null },
      ]);
      assert.deepEqual(calls, []);
    },
  );
});
