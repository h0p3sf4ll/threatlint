'use strict';

/**
 * False-positive review of ServiceNow AVITs from the Workbench, with bounded independent reviews. For each AVIT:
 *   1. `threatlint avit fetch`    – the AVIT (CodeSecurity, or another tool/view: no Semgrep step)
 *   2. `threatlint avit checkout` – its repository and branch, from the AVIT fields
 *   3. the Findings triage agent, with the selected model, against that checkout
 *   4. preflight eligible false-positive rule tuning before writing the redacted Markdown and PDF report
 *   5. `threatlint avit resolve`  – attach the PDF report; close a false positive and tune Semgrep; note an unverified true positive;
 *                                   leave a true positive open with a work note; deletes the checkout
 * ServiceNow, Git, and Semgrep work goes through the Python CLI so the Workbench and `/fp-review` behave
 * identically. Each AVIT gets its own report and its own closure; one AVIT failing does not stop the rest.
 * The report is not kept locally: it is attached to the AVIT, then its files and history entry are deleted.
 *
 * Production code imports only createAvitBatch (server.js) and parseBatchInput and avitExecution
 * (avit-runs.cjs) from here. The re-exports redactSecrets (checkout-redaction.cjs), resolveOutcome,
 * outcomeActions, terminalResult and avitRecordUrl (avit-review-policy.cjs), and errorOf, runCli, setupStatus,
 * pythonPath and python (python-cli.cjs) are kept for tests and old imports; production code imports them from
 * those modules. planBatch is used here and exported only for tests.
 */

const { providerRequest } = require('./pipeline.cjs');
const servicenow = require('./servicenow.cjs');
const { readServiceNow } = require('./threatlint-config.cjs');
const { orgValue } = require('./org-config.cjs');
const { HttpError } = require('./http.cjs');
const { mapBounded, batchExecution, checkAbort, createLimiter } = require('./concurrency.cjs');
const { pythonPath, python, runCli, lastLine, errorOf, setupStatus } = require('./python-cli.cjs');
const { redactSecrets } = require('./checkout-redaction.cjs');
const {
  resolveOutcome,
  avitRecordUrl,
  outcomeActions,
  terminalResult,
} = require('./avit-review-policy.cjs');

/** What a run says when the single-AVIT review cannot be loaded (avit-review.cjs). */
const REVIEW_UNAVAILABLE =
  'The AVIT review could not be loaded. Restart the Workbench; if it persists, reinstall Threatlint.';

function avitExecution(value) {
  try {
    const raw = typeof value === 'string' ? JSON.parse(value) : value;
    if (
      raw &&
      typeof raw === 'object' &&
      (Object.hasOwn(raw, 'maxModelRuns') || Object.hasOwn(raw, 'plannedModelRuns'))
    ) {
      throw new Error(
        'AVIT triage accepts execution.mode and execution.maxConcurrency; total model-run budgets are not supported',
      );
    }
    const { mode, maxConcurrency } = batchExecution(raw);
    return { mode, maxConcurrency };
  } catch (error) {
    throw new HttpError(error.message);
  }
}

const TOKEN_SPLIT = /[\s,;]+/;
// The most unique AVIT, SCTASK, and ISST numbers one pasted list may name. Shown to the user when exceeded.
const MAX_BATCH_REFERENCES = 15_000;
const SCTASK_PATTERN = /^SCTASK\d{7,10}$/;
const ISST_PATTERN = /^ISST\d{7,15}$/;
const RITM_PATTERN = /^RITM\d{7,10}$/;
const RITM_UNSUPPORTED =
  'RITM numbers are recognized but cannot be expanded into AVITs yet; remove them or enter their AVIT, SCTASK, or ISST numbers instead.';
/**
 * A pasted list of AVIT, SCTASK, ISST, and RITM numbers in any mix, separated by commas, spaces, semicolons, or new
 * lines. Returns each kind deduplicated, plus `order` (all kinds, input order) so tasks and ISSTs expand in place.
 */
function parseBatchInput(value) {
  const text = Array.isArray(value) ? value.join(' ') : String(value ?? '');
  const tokens = [...new Set(text.toUpperCase().split(TOKEN_SPLIT).filter(Boolean))];
  if (tokens.length > MAX_BATCH_REFERENCES)
    throw new HttpError(
      `Too many records: ${tokens.length.toLocaleString('en-US')} unique numbers were entered, but at most ${MAX_BATCH_REFERENCES.toLocaleString('en-US')} can be taken in at once. Remove ${(tokens.length - MAX_BATCH_REFERENCES).toLocaleString('en-US')} and run them in another batch.`,
    );
  const invalid = tokens.filter(
    token =>
      !servicenow.AVIT_PATTERN.test(token) &&
      !SCTASK_PATTERN.test(token) &&
      !ISST_PATTERN.test(token) &&
      !RITM_PATTERN.test(token),
  );
  if (invalid.length)
    throw new HttpError(
      `Not an AVIT, SCTASK, ISST, or RITM number: ${invalid.slice(0, 5).join(', ')} (expected AVIT plus 7 to 15 digits, e.g. AVIT000000095938462; SCTASK plus 7 to 10 digits, e.g. SCTASK14120565; ISST plus 7 to 15 digits, e.g. ISST0012345; or RITM plus 7 to 10 digits, e.g. RITM0012345)`,
    );
  if (!tokens.length) throw new HttpError('Enter at least one AVIT, SCTASK, ISST, or RITM number');
  return {
    avits: tokens.filter(token => token.startsWith('AVIT')),
    sctasks: tokens.filter(token => SCTASK_PATTERN.test(token)),
    issts: tokens.filter(token => ISST_PATTERN.test(token)),
    ritms: tokens.filter(token => RITM_PATTERN.test(token)),
    order: tokens,
  };
}

/**
 * The review order: input order, each SCTASK or ISST replaced by its AVITs. An AVIT named twice (directly or by
 * more than one group) is reviewed once; `shared[number]` lists a group's AVITs that an earlier entry already
 * queued. There is no batch limit by default; a `max` returns the remainder as `skipped` (reported, never dropped).
 */
function planBatch(order, fromTasks, max = Infinity) {
  const all = [],
    shared = {};
  for (const token of order) {
    const isGroup = !token.startsWith('AVIT');
    const avits = isGroup ? fromTasks[token] || [] : [token];
    for (const avit of avits) {
      if (!all.includes(avit)) all.push(avit);
      else if (isGroup) (shared[token] ||= []).push(avit);
    }
  }
  return { all, shared, kept: all.slice(0, max), skipped: all.slice(max) };
}

function createAvitBatch({ store, reports, override, integrations = {} }) {
  const cli = integrations.threatlintCli || runCli;
  const cleanup = require('./temp-cleanup.cjs').createTempCleanup({
    directory: store.directory,
    remove: integrations.removeAvitTemporaryDirectory,
  });
  // ServiceNow values typed on the page this session count as configured.
  const missingSetup = async env =>
    (await setupStatus(cli, env)).filter(
      item =>
        !item.configured && !(item.name.startsWith('ServiceNow') && env.THREATLINT_SNOW_CLIENT_ID),
    );
  const semgrepVersion = integrations.semgrepVersion || servicenow.semgrepVersion;
  // The single-AVIT review loads with the first run, not with the Workbench. Each batch builds its own reviewer over
  // its own store, reports, override and cleanup. A failed load carries paths and a require stack, so the run fails
  // with REVIEW_UNAVAILABLE instead, and the next run tries again.
  let reviewer;
  function loadReviewer() {
    if (reviewer) return reviewer;
    let createAvitReview;
    try {
      ({ createAvitReview } = require('./avit-review.cjs'));
    } catch {
      throw new HttpError(REVIEW_UNAVAILABLE, 500);
    }
    reviewer = createAvitReview({ cli, store, reports, override, cleanup });
    return reviewer;
  }

  function validate(message) {
    // SCTASK and ISST numbers are expanded server-side (SCTASK from its description, ISST by repository + branch).
    if (message.createFixPr !== undefined && typeof message.createFixPr !== 'boolean')
      throw new HttpError('createFixPr must be true or false');
    const { avits: numbers, sctasks, issts, ritms, order } = parseBatchInput(message.avits);
    if (ritms.length) throw new HttpError(RITM_UNSUPPORTED);
    return {
      numbers,
      sctasks,
      issts,
      order,
      settings: providerRequest(message),
      execution: avitExecution(message.execution),
    };
  }

  /** Session-only ServiceNow values from the page; anything blank comes from the saved Threatlint config. */
  function cliEnv(message) {
    const snow =
      message.servicenow && typeof message.servicenow === 'object' ? message.servicenow : {};
    const saved = readServiceNow();
    const env = {};
    const instance = snow.instance || saved.instance || orgValue('snowInstance');
    if (instance) env.THREATLINT_SNOW_INSTANCE = servicenow.validateInstanceUrl(instance);
    const credentials = snow.clientId && snow.clientSecret ? snow : saved;
    if (credentials.clientId && credentials.clientSecret) {
      env.THREATLINT_SNOW_CLIENT_ID = String(credentials.clientId);
      env.THREATLINT_SNOW_CLIENT_SECRET = String(credentials.clientSecret);
    }
    if (typeof message.awsProfile === 'string' && /^[\w.@+-]{1,128}$/.test(message.awsProfile))
      env.THREATLINT_AWS_PROFILE = message.awsProfile;
    return env;
  }

  // A queue can run for hours: keep the Mac from idle-sleeping until it finishes, succeeds or fails.
  async function run(message, rawSend, controller) {
    const release = (integrations.keepAwake || require('./keep-awake.cjs').keepAwake)();
    try {
      return await runQueue(message, rawSend, controller);
    } finally {
      release();
    }
  }

  async function runQueue(message, rawSend, controller) {
    // Every event carries the time it happened, so the page can keep a timestamped history per card and per run.
    const send = event => rawSend({ at: new Date().toISOString(), ...event });
    const { numbers, sctasks, issts, order, settings, execution } = validate(message);
    checkAbort(controller.signal);
    const { reviewOne } = loadReviewer();
    await cleanup.retry();
    checkAbort(controller.signal);
    const writeback = createLimiter(1);
    const semgrep = await semgrepVersion();
    const env = cliEnv(message);
    const instance =
      env.THREATLINT_SNOW_INSTANCE ||
      process.env.THREATLINT_SNOW_INSTANCE ||
      readServiceNow().instance ||
      orgValue('snowInstance');
    const setup = await missingSetup(env);
    const missingSemgrepToken = setup.some(item => item.name === 'Semgrep API token');
    const missing = setup.filter(item => item.name !== 'Semgrep API token');
    if (missing.length)
      throw Object.assign(
        new HttpError(
          `Finish setup first: ${missing.map(item => `${item.name} (${item.fix})`).join('; ')}`,
          412,
        ),
        { code: 'setup_incomplete' },
      );
    const profile =
      typeof message.awsProfile === 'string' && /^[\w.@+-]{1,128}$/.test(message.awsProfile)
        ? ['--aws-profile', message.awsProfile]
        : [];
    // SCTASKs name their AVITs in the description; ISSTs identify theirs by repository and branch. Both expand to
    // AVITs, are reviewed the same way, and are finalized by their own CLI verb (sctask close vs isst summarize).
    const groupKind = {};
    for (const task of sctasks) groupKind[task] = 'sctask';
    for (const number of issts) groupKind[number] = 'isst';
    const groups = [...sctasks, ...issts];
    const groupNoun = kind => (kind === 'isst' ? 'ISST' : 'task');
    for (const number of groups)
      send({
        type: 'sctask_item',
        sctask: number,
        kind: groupKind[number],
        stage: 'queued',
        detail:
          groupKind[number] === 'isst'
            ? 'Waiting to find the ISST’s AVITs'
            : 'Waiting to read the task description',
      });
    const fromTasks = {};
    for (const number of groups) {
      const kind = groupKind[number];
      if (controller.signal.aborted) {
        send({
          type: 'sctask_item',
          sctask: number,
          kind,
          stage: 'cancelled',
          detail: `Cancelled before the ${groupNoun(kind)} was read`,
          done: true,
        });
        continue;
      }
      send({
        type: 'sctask_item',
        sctask: number,
        kind,
        stage: 'expanding',
        detail:
          kind === 'isst'
            ? 'Finding the AVITs on the ISST’s repository and branch'
            : 'Reading the AVITs named in the task description',
      });
      let listed;
      try {
        listed = await cli([kind, 'avits', number, ...profile], { env, signal: controller.signal });
      } catch (error) {
        listed = { code: 1, stdout: '', stderr: error.message };
      }
      let avits = [];
      try {
        avits = JSON.parse(lastLine(listed.stdout)).avits || [];
      } catch {
        /* reported below */
      }
      avits = [
        ...new Set(
          avits
            .map(avit => String(avit).toUpperCase())
            .filter(avit => servicenow.AVIT_PATTERN.test(avit)),
        ),
      ];
      if (listed.code !== 0 || !avits.length) {
        send({
          type: 'sctask_item',
          sctask: number,
          kind,
          stage: 'error',
          detail: errorOf(listed) || `The ${groupNoun(kind)} names no AVITs`,
          done: true,
          result: 'error',
        });
        continue;
      }
      fromTasks[number] = avits;
    }
    // The number of AVITs stays unlimited; only simultaneous reviews are bounded.
    const { all, shared } = planBatch(order, fromTasks);
    for (const [number, avits] of Object.entries(fromTasks)) {
      const kind = groupKind[number];
      send({
        type: 'sctask_item',
        sctask: number,
        kind,
        stage: 'reviewing',
        avits,
        shared: shared[number] || [],
        detail: `${avits.length} AVIT${avits.length === 1 ? '' : 's'} ${kind === 'isst' ? 'on this ISST' : 'in the description'}${shared[number]?.length ? ` · ${shared[number].length} also listed earlier (reviewed once)` : ''}`,
      });
    }
    if (!all.length && !groups.length)
      throw new HttpError('Enter at least one AVIT, SCTASK, ISST, or RITM number');
    send({
      type: 'avit_batch_start',
      avits: all,
      sctasks: sctasks.filter(number => fromTasks[number]),
      issts: issts.filter(number => fromTasks[number]),
      requested: groups,
      truncated: null,
      execution,
    });
    const finished = new Set();
    const finalizeGroup = async number => {
      const kind = groupKind[number];
      send({
        type: 'sctask_item',
        sctask: number,
        kind,
        stage: 'resolving',
        detail:
          kind === 'isst'
            ? 'Attaching true-positive reports to the ISST and commenting'
            : 'Attaching each AVIT report and commenting on the task',
      });
      try {
        // ISST: only true-positive reports are attached, and Threatlint never closes the ISST (true positives need
        // remediation). SCTASK: every AVIT report is attached and the task is closed once all its AVITs are decided.
        const finalized =
          kind === 'isst'
            ? await cli(['isst', 'summarize', number, '--yes', ...profile], { env })
            : await cli(['sctask', 'close', number, '--yes', ...profile], { env });
        const out = `${finalized.stdout}\n${finalized.stderr}`;
        const ok = finalized.code === 0;
        const isClosed = ok && kind !== 'isst' && /✓ Closed /.test(out);
        const closureReady = ok && kind === 'isst' && /can be closed/.test(out);
        send({
          type: 'sctask_item',
          sctask: number,
          kind,
          done: true,
          stage: ok ? 'done' : 'error',
          result: !ok ? 'error' : isClosed ? 'closed' : 'noted',
          detail: !ok
            ? errorOf(finalized)
            : kind === 'isst'
              ? closureReady
                ? 'True-positive reports attached; all findings were false positives, so the ISST and SCAN request can be closed'
                : 'True-positive reports attached and the ISST annotated; left open for remediation of the true positives'
              : isClosed
                ? 'Closed with the Threatlint comment and every AVIT report attached'
                : 'Comment added; left open until every AVIT is decided',
        });
      } catch (error) {
        send({
          type: 'sctask_item',
          sctask: number,
          kind,
          done: true,
          stage: 'error',
          result: 'error',
          detail: error.message,
        });
      }
    };
    // A group is finalized as soon as its own AVITs are reviewed, without waiting for the rest of the batch.
    const pending = new Set(Object.keys(fromTasks));
    let groupTail = Promise.resolve();
    const finalizeReady = () => {
      for (const number of [...pending]) {
        if (controller.signal.aborted) return;
        if (!fromTasks[number].every(avit => finished.has(avit))) continue;
        // Reserve synchronously before any await: overlapping completions must finalize each group once.
        pending.delete(number);
        groupTail = groupTail.then(async () => {
          try {
            await writeback(() => finalizeGroup(number), { signal: controller.signal });
          } catch (error) {
            send({
              type: 'sctask_item',
              sctask: number,
              kind: groupKind[number],
              stage: controller.signal.aborted ? 'cancelled' : 'error',
              detail: controller.signal.aborted
                ? 'Cancelled before the group update started'
                : error.message,
              done: true,
              result: controller.signal.aborted ? 'skipped' : 'error',
            });
          }
        });
      }
    };
    const started = new Set();
    try {
      await mapBounded(
        all,
        async avit => {
          started.add(avit);
          await reviewOne(avit, {
            settings,
            message,
            semgrep,
            missingSemgrepToken,
            env,
            instance,
            profile,
            signal: controller.signal,
            send,
            writeback,
          });
          finished.add(avit);
          for (const number of pending) {
            const avits = fromTasks[number];
            if (avits.includes(avit))
              send({
                type: 'sctask_item',
                sctask: number,
                kind: groupKind[number],
                stage: 'reviewing',
                progress: {
                  reviewed: avits.filter(item => finished.has(item)).length,
                  total: avits.length,
                },
                detail: `${avit} reviewed · ${avits.filter(item => finished.has(item)).length} of ${avits.length} AVITs done`,
              });
          }
          finalizeReady();
        },
        { concurrency: execution.maxConcurrency, signal: controller.signal },
      );
    } catch (error) {
      if (!controller.signal.aborted) throw error;
    } finally {
      await groupTail;
    }
    for (const avit of all.filter(avit => !started.has(avit)))
      send({
        type: 'avit_item',
        avit,
        stage: 'cancelled',
        detail: 'Cancelled before starting',
        done: true,
        result: 'skipped',
      });
    for (const number of pending)
      send({
        type: 'sctask_item',
        sctask: number,
        kind: groupKind[number],
        stage: 'cancelled',
        detail: `Cancelled before every AVIT was reviewed; the ${groupNoun(groupKind[number])} was not updated`,
        done: true,
        result: 'skipped',
      });
    send({ type: 'avit_batch_complete', cancelled: controller.signal.aborted });
  }

  return { run, retryCleanup: cleanup.retry };
}

module.exports = {
  createAvitBatch,
  avitExecution,
  redactSecrets,
  resolveOutcome,
  outcomeActions,
  terminalResult,
  parseBatchInput,
  planBatch,
  errorOf,
  avitRecordUrl,
  runCli,
  setupStatus,
  pythonPath,
  python,
};
