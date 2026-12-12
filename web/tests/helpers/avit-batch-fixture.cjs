'use strict';

/**
 * The AVIT batch runner (createAvitBatch) over a scripted Threatlint CLI, a stub model, a real store and a real
 * report writer whose PDF export is a stand-in. No process starts and nothing leaves the temp folder.
 *
 * Gates hold a model run, a CLI command, a write or a cleanup until the test releases it; the fixture counts
 * concurrent model runs (modelActive / maxModelActive) and concurrent external writes (writeActive /
 * maxWriteActive), and records every CLI call, model run and checkout removal. hooks: cli, model, write, cleanup
 * (async functions that may wait on a gate), groups (SCTASK/ISST number -> AVITs), removed (an AVIT whose
 * repository is gone), fixPr, pendingCleanup, slots (Workbench-wide review slots).
 *
 * The runner's review slots and record claims are the fixture's (`reviewSlots`, `claims`), so another runner built
 * over the same fixture (helpers/scanner-batch-fixture.cjs) shares them, as runners share them in a Workbench.
 *
 * Require it after setting THREATLINT_HOME (ServiceNow settings) and THREATLINT_MODEL_CONCURRENCY (read when the
 * pipeline loads); avit-concurrency.test.cjs shows the setup.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createAvitBatch } = require('../../lib/avit-batch.cjs');
const { createReviewSlots } = require('../../lib/concurrency.cjs');
const { createClaims } = require('../../lib/review-claims.cjs');
const { createStore } = require('../../lib/store.cjs');
const { createReportWriter } = require('../../lib/report-writer.cjs');

const avit = index => 'AVIT' + String(1000000 + index);
const review = id =>
  `# Finding Review\n\n## [FR-001] Synthetic finding\n**Original finding**: ${id}; fixture; code; file.js:1\n**Disposition**: TRUE POSITIVE\n**Severity**: HIGH\n**Confidence**: CONFIRMED\n**Evidence**: file.js:1 uses the unchecked value.\n**Proposed fix**: Validate the value.\n`;
const abortError = () => Object.assign(new Error('Cancelled'), { name: 'AbortError' });
async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error('Fixture barrier did not complete')), 5000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}
function abortable(promise, signal) {
  if (signal.aborted) return Promise.reject(abortError());
  return new Promise((resolve, reject) => {
    const abort = () => {
      signal.removeEventListener('abort', abort);
      reject(abortError());
    };
    signal.addEventListener('abort', abort, { once: true });
    promise.then(
      value => {
        signal.removeEventListener('abort', abort);
        resolve(value);
      },
      error => {
        signal.removeEventListener('abort', abort);
        reject(error);
      },
    );
  });
}
function fixture(t, hooks = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-parallel-'));
  const store = createStore(directory),
    reports = createReportWriter(store, {
      convertToPdf: async (_md, docx) => {
        await Promise.resolve();
        fs.writeFileSync(docx, 'Synthetic Word artifact');
      },
    });
  const events = [],
    calls = [],
    models = [],
    removals = [],
    held = [],
    pending = [],
    waiters = [];
  const context = {
    directory,
    store,
    reports,
    events,
    calls,
    models,
    removals,
    gate() {
      let release;
      const promise = new Promise(resolve => {
        release = resolve;
      });
      held.push(release);
      return { promise, release };
    },
    send(event) {
      events.push(event);
      for (const waiter of [...waiters])
        if (waiter.predicate(event)) {
          waiters.splice(waiters.indexOf(waiter), 1);
          waiter.resolve(event);
        }
    },
    event(predicate) {
      const found = events.find(predicate);
      if (found) return Promise.resolve(found);
      return bounded(new Promise(resolve => waiters.push({ predicate, resolve })));
    },
    /** Settles with the work a test started outside run(), so cleanup waits for it too. */
    track(promise) {
      pending.push(promise);
      return promise;
    },
  };
  const threatlintCli = async (args, options = {}) => {
    calls.push({ args, options });
    if (hooks.cli) {
      const result = await hooks.cli(args, options, context);
      if (result !== undefined) return result;
    }
    const [kind, command, id] = args;
    if (kind === 'setup') return { code: 0, stdout: '[]', stderr: '' };
    if (['sctask', 'isst'].includes(kind) && command === 'avits')
      return { code: 0, stdout: JSON.stringify({ avits: hooks.groups[id] }), stderr: '' };
    if (command === 'fetch') {
      fs.writeFileSync(args[args.indexOf('-o') + 1], `## ${id}\n`);
      return { code: 0, stdout: '', stderr: '' };
    }
    if (command === 'checkout') {
      if (id === hooks.removed)
        return { code: 1, stdout: '', stderr: 'ERROR: repository fixture was not found' };
      const repo = args[args.indexOf('--dir') + 1];
      fs.mkdirSync(repo, { recursive: true });
      fs.writeFileSync(path.join(repo, 'file.js'), 'fixture source\n');
      return {
        code: 0,
        stdout: JSON.stringify({
          kind: 'sca',
          name: 'fixture',
          branch: 'main',
          ...(hooks.fixPr ? { scm: 'github', organization: 'fixture' } : {}),
        }),
        stderr: '',
      };
    }
    if (command === 'prepare-fix')
      return { code: 0, stdout: JSON.stringify({ status: 'ready', issues: [] }), stderr: '' };
    if (['resolve', 'fix-pr', 'close-removed', 'close', 'summarize'].includes(command)) {
      context.writeActive = (context.writeActive || 0) + 1;
      context.maxWriteActive = Math.max(context.maxWriteActive || 0, context.writeActive);
      assert.equal(
        options.signal,
        undefined,
        'an admitted update finishes without an abort signal',
      );
      try {
        if (command === 'resolve') {
          const report = args[args.indexOf('--report') + 1],
            markdown = fs.readFileSync(report, 'utf8');
          assert.ok(markdown.includes(id));
          assert.deepEqual([...new Set(markdown.match(/AVIT\d+/g))], [id]);
          assert.ok(fs.existsSync(args[args.indexOf('--pdf') + 1]));
        }
        if (hooks.write) await hooks.write(args, context);
        if (command === 'fix-pr')
          return {
            code: 0,
            stdout: JSON.stringify({
              status: 'created',
              url: 'https://github.com/fixture/repo/pull/1',
            }),
            stderr: '',
          };
        return {
          code: 0,
          stdout:
            command === 'resolve'
              ? '  ✓ Attached report.docx\n  ✓ Work note added; AVIT left open\n'
              : command === 'close'
                ? `  ✓ Closed ${id}\n`
                : 'Completed\n',
          stderr: '',
        };
      } finally {
        context.writeActive--;
      }
    }
    throw new Error('Unexpected fixture command');
  };
  const override = async args => {
    const id = /servicenow-(AVIT\d+)\.md/.exec(args.userMessage)[1];
    models.push({ id, args });
    context.modelActive = (context.modelActive || 0) + 1;
    context.maxModelActive = Math.max(context.maxModelActive || 0, context.modelActive);
    try {
      if (hooks.model) await hooks.model(id, args, context);
      return review(id);
    } finally {
      context.modelActive--;
    }
  };
  const integrations = {
    threatlintCli,
    semgrepVersion: async () => '1.186.0',
    removeAvitTemporaryDirectory: async (work, options) => {
      removals.push(work);
      if (hooks.cleanup) await hooks.cleanup(work, context);
      await fs.promises.rm(work, options);
    },
  };
  const stale = hooks.pendingCleanup
    ? fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-avit-'))
    : null;
  if (stale)
    fs.writeFileSync(path.join(directory, 'pending-avit-cleanup.json'), JSON.stringify([stale]));
  const reviewSlots = createReviewSlots(hooks.slots),
    claims = createClaims();
  const batch = createAvitBatch({ store, reports, override, integrations, reviewSlots, claims });
  Object.assign(context, {
    batch,
    reviewSlots,
    claims,
    integrations,
    override,
    message: {
      provider: 'lmstudio',
      model: 'fixture',
      createFixPr: !!hooks.fixPr,
      servicenow: {
        instance: 'https://fixture.service-now.com',
        clientId: 'synthetic-client',
        clientSecret: 'synthetic-secret',
      },
    },
    /** One batch run; `set` ({ runId, name }) names it for other sets, as avit-runs.cjs does. */
    run(ids, options = {}, controller = new AbortController(), set = undefined) {
      const promise = batch.run(
        { ...context.message, avits: ids.join(' '), ...options },
        context.send,
        controller,
        set,
      );
      pending.push(promise);
      return promise;
    },
  });
  t.after(async () => {
    for (const release of held) release();
    await Promise.allSettled(pending);
    if (stale) fs.rmSync(stale, { recursive: true, force: true });
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return context;
}

module.exports = { avit, bounded, abortable, fixture };
