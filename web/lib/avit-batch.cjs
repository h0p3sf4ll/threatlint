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
 * The report is not kept locally: it is attached to the AVIT, then its files and history entry are deleted. When
 * ServiceNow does not complete that update, a copy of the finished report is kept (pending-writebacks.cjs) so
 * retryWriteback can update the AVIT later without reviewing again, on the instance it was reviewed for; the
 * checkout is never kept. One review is kept per AVIT, and a newer review of it replaces the kept one.
 *
 * Several review sets (avit-runs.cjs) run at once through one createAvitBatch. What every kind of set shares is
 * created once per Workbench (server.js) and passed in, so DefectDojo and SonarQube sets (scanner-batch.cjs) use it
 * too:
 * - review slots (THREATLINT_REVIEW_SLOTS) cap reviews in progress across all sets, FIFO; each set's own
 *   execution.maxConcurrency still bounds that set;
 * - record claims (review-claims.cjs): the first set to claim an AVIT, SCTASK or ISST reviews and updates it and
 *   other sets show its result. A set waiting on a claim holds no slot and no lane (claim, then slot, then lane),
 *   so sets can never wait on each other in a cycle.
 * - the external-update lane: every ServiceNow, fix-PR and Semgrep write from any set, and every write a person
 *   makes outside the sets (manual-writes.cjs), runs one at a time, so Semgrep tuning never races and an AVIT is
 *   never updated by two writers at once.
 * A kept review's retry (retryWriteback) takes its AVIT's claim and the lane too, so it runs beside the sets: a set
 * that reaches the AVIT meanwhile shows the retry's result, and a retry waits for no set that holds the AVIT.
 *
 * Source control: integrations.scmCredentials() (server.js) is the Workbench's hand-off for the set
 * (scm-handoff.cjs), resolved once when it starts; only `avit checkout`, `close-removed` and `fix-pr` get its
 * environment (avit-review.cjs), every event's detail is redacted of its tokens, and an Azure DevOps
 * connection in it stands for the CLI's own Azure DevOps PAT in the setup check.
 *
 * Production code imports only createAvitBatch (server.js) and parseBatchInput and avitExecution
 * (avit-runs.cjs) from here. The re-exports redactSecrets (checkout-redaction.cjs), resolveOutcome,
 * outcomeActions, terminalResult and avitRecordUrl (avit-review-policy.cjs), and errorOf, runCli, setupStatus,
 * pythonPath and python (python-cli.cjs) are kept for tests and old imports; production code imports them from
 * those modules. planBatch is used here and exported only for tests.
 */

const { plannedSettings, runSettings } = require('./pipeline.cjs');
const { requireOrganization } = require('./organization-model.cjs');
const servicenow = require('./servicenow.cjs');
const { readServiceNow } = require('./threatlint-config.cjs');
const { orgValue } = require('./org-config.cjs');
const { HttpError } = require('./http.cjs');
const { NO_HANDOFF } = require('./scm-handoff.cjs');
const {
  mapBounded,
  batchExecution,
  checkAbort,
  createReviewSlots,
  createUpdateLane,
} = require('./concurrency.cjs');
const {
  createClaims,
  claimKey,
  decided,
  reviewRecord,
  stoppedBy,
  STOPPED,
  CANCELLED_BEFORE_STARTING,
} = require('./review-claims.cjs');
const { pythonPath, python, runCli, lastLine, errorOf, setupStatus } = require('./python-cli.cjs');
const { redactSecrets } = require('./checkout-redaction.cjs');
const { OWN_WORK, scopeKey } = require('./work-scope.cjs');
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
      `Too many records: ${tokens.length.toLocaleString('en-US')} unique numbers were entered, but at most ${MAX_BATCH_REFERENCES.toLocaleString('en-US')} can be taken in at once. Remove ${(tokens.length - MAX_BATCH_REFERENCES).toLocaleString('en-US')} and start them in another review set.`,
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
  const queued = new Set(),
    shared = {};
  for (const token of order) {
    const isGroup = !token.startsWith('AVIT');
    const avits = isGroup ? fromTasks[token] || [] : [token];
    for (const avit of avits) {
      if (!queued.has(avit)) queued.add(avit);
      else if (isGroup) (shared[token] ||= []).push(avit);
    }
  }
  const all = [...queued];
  return { all, shared, kept: all.slice(0, max), skipped: all.slice(max) };
}

const WAITING_FOR_LANE =
  'Waiting for another service update to finish (updates run one at a time across the Workbench)';
// Who holds an AVIT's claim during a kept review's retry when no listed set kept the review.
const RETRY_OWNER = 'a ServiceNow update retry';

/** `--aws-profile NAME` for the CLI, from the page's AWS profile when it is a valid name. */
function awsProfileArgs(message) {
  return typeof message.awsProfile === 'string' && /^[\w.@+-]{1,128}$/.test(message.awsProfile)
    ? ['--aws-profile', message.awsProfile]
    : [];
}

/** The origin of an instance URL, or '' when there is none or it cannot be read. */
function originOf(instance) {
  try {
    return instance ? new URL(instance).origin : '';
  } catch {
    return '';
  }
}
// What a set copies from another set's final AVIT event when it shows that result.
const MIRRORED_FIELDS = ['stage', 'detail', 'disposition', 'outcome', 'url', 'result'];
// What an AVIT's final event adds when it fails or is cancelled before its review.
const ENDINGS = { error: { result: 'error' }, cancelled: { result: 'skipped' } };

/**
 * `reviewSlots` (concurrency.cjs createReviewSlots) and `claims` (review-claims.cjs createClaims) are the
 * Workbench's, shared with every other kind of set; `updateLane` (concurrency.cjs createUpdateLane) is the
 * Workbench's too, shared with the writes a person makes outside the sets (manual-writes.cjs). Without them (tests,
 * older callers) the runner makes its own: `slots` review slots (default THREATLINT_REVIEW_SLOTS), claims among its
 * own sets and a lane of its own.
 */
function createAvitBatch({
  store,
  reports,
  override,
  integrations = {},
  slots,
  reviewSlots = createReviewSlots(slots),
  claims = createClaims(),
  updateLane: writeback = createUpdateLane(),
  work = OWN_WORK,
  organizationModel,
}) {
  const cli = integrations.threatlintCli || runCli;
  const cleanup = require('./temp-cleanup.cjs').createTempCleanup({
    directory: store.directory,
    remove: integrations.removeAvitTemporaryDirectory,
  });
  // Finished reviews whose ServiceNow update did not complete, kept for a write-back retry (no checkout, no secrets).
  const pending = require('./pending-writebacks.cjs').createPendingWritebacks({
    directory: integrations.pendingWritebacksDirectory ?? store.directory,
  });
  const scmCredentials = integrations.scmCredentials || (async () => NO_HANDOFF);
  // ServiceNow values typed on the page this session count as configured, and an Azure DevOps connection
  // handed to the run stands for the CLI's own PAT. With only the hand-off to use, that PAT counts for nothing.
  const missingSetup = async (env, scm = NO_HANDOFF) =>
    (await setupStatus(cli, env)).filter(
      item =>
        !item.configured &&
        !(item.name.startsWith('ServiceNow') && env.THREATLINT_SNOW_CLIENT_ID) &&
        !(item.name === 'Azure DevOps PAT' && (scm.only || scm.providers.includes('azure-devops'))),
    );
  const semgrepVersion = integrations.semgrepVersion || servicenow.semgrepVersion;
  // The single-AVIT review loads with the first run, not with the Workbench. One reviewer is built over this
  // Workbench's store, reports, override and cleanup and shared by every set; it keeps no state between reviews.
  // A failed load carries paths and a require stack, so the run fails with REVIEW_UNAVAILABLE instead, and the next
  // run tries again.
  let reviewer;
  function loadReviewer() {
    if (reviewer) return reviewer;
    let createAvitReview;
    try {
      ({ createAvitReview } = require('./avit-review.cjs'));
    } catch {
      throw new HttpError(REVIEW_UNAVAILABLE, 500);
    }
    reviewer = createAvitReview({ cli, store, reports, override, cleanup, pending });
    return reviewer;
  }

  function validate(message) {
    // SCTASK and ISST numbers are expanded server-side (SCTASK from its description, ISST by repository + branch).
    if (message.createFixPr !== undefined && typeof message.createFixPr !== 'boolean')
      throw new HttpError('createFixPr must be true or false');
    const { sctasks, issts, ritms, order } = parseBatchInput(message.avits);
    if (ritms.length) throw new HttpError(RITM_UNSUPPORTED);
    return {
      sctasks,
      issts,
      order,
      settings: plannedSettings(message),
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

  /** The ServiceNow instance the CLI writes to with `env` (it inherits the process environment), or ''. */
  function snowInstance(env) {
    return (
      env.THREATLINT_SNOW_INSTANCE ||
      process.env.THREATLINT_SNOW_INSTANCE ||
      readServiceNow({ secret: false }).instance ||
      orgValue('snowInstance') ||
      ''
    );
  }

  /**
   * Runs one review set. A queue can run for hours: keep the Mac from idle-sleeping until it finishes, succeeds or
   * fails. `context` ({ runId, name }) is how other sets name this one when they share a record with it; its
   * `organization` is what the set is for (work-scope.cjs), and only sets for the same one share a record's result.
   */
  async function run(message, rawSend, controller, context = {}) {
    const release = (integrations.keepAwake || require('./keep-awake.cjs').keepAwake)();
    const { organization = null, ...named } = context;
    const member = claims.join({ ...named, scope: scopeKey(organization) });
    const ended = work.track(organization, () => controller.abort());
    try {
      return await runQueue(message, rawSend, controller, member, organization);
    } finally {
      // However the set ended, whatever it still holds is released, so a set waiting on it takes over.
      ended();
      member.leave();
      release();
    }
  }

  async function runQueue(message, rawSend, controller, member, organization) {
    // The last final event of each AVIT in this set: what its claim settles with, and proof that none is left
    // without one. Group claims settle on their own final event, however the group ends.
    const finals = new Map(),
      groupClaims = new Map();
    let scm = NO_HANDOFF;
    // Every event carries the time it happened, so the page can keep a timestamped history per card and per run.
    const send = event => {
      const stamped = {
        at: new Date().toISOString(),
        ...event,
        ...(typeof event.detail === 'string' ? { detail: scm.redact(event.detail) } : {}),
      };
      rawSend(stamped);
      if (!stamped.done) return;
      if (stamped.type === 'avit_item') finals.set(stamped.avit, stamped);
      else if (stamped.type === 'sctask_item')
        groupClaims.get(stamped.sctask)?.release(decided(stamped));
    };
    const { sctasks, issts, order, settings: planned, execution } = validate(message);
    requireOrganization(message, organization);
    checkAbort(controller.signal);
    const { reviewOne } = loadReviewer();
    await retryCleanup();
    checkAbort(controller.signal);
    const semgrep = await semgrepVersion();
    const env = cliEnv(message);
    const instance = snowInstance(env);
    scm = await scmCredentials({ work: organization });
    const setup = await missingSetup(env, scm);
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
    const settings = await runSettings(planned, {
      ...{ organizationModel, purpose: 'review', work: organization },
    });
    const profile = awsProfileArgs(message);
    // SCTASKs name their AVITs in the description; ISSTs identify theirs by repository and branch. Both expand to
    // AVITs, are reviewed the same way, and are finalized by their own CLI verb (sctask close vs isst summarize).
    const groupKind = {};
    for (const task of sctasks) groupKind[task] = 'sctask';
    for (const number of issts) groupKind[number] = 'isst';
    const groups = [...sctasks, ...issts];
    const groupNoun = kind => (kind === 'isst' ? 'ISST' : 'task');
    // Settles when the set is stopped, so waiting on another set's claim never outlives a Stop.
    const stopped = stoppedBy(controller.signal);
    /**
     * A task or ISST another set is already updating is neither expanded nor finalized here: this set shows that
     * set's final result. If that set stops first, the group is left for a new set (its AVITs are not known here), as
     * it is when that set works for another organization, whose result is not this set's to show (owner null).
     */
    const mirrorGroup = async (number, { owner, settled, wait }) => {
      const item = { type: 'sctask_item', sctask: number, kind: groupKind[number] };
      if (!owner) {
        send({
          ...item,
          stage: 'cancelled',
          detail: 'Another review set is updating it now; start it again when that has finished',
          done: true,
          result: 'skipped',
        });
        return;
      }
      if (!settled)
        send({
          ...item,
          stage: 'queued',
          detail: `Being updated by ${owner.name}; this set will show that result`,
          waitingOn: owner,
        });
      const outcome = await Promise.race([wait, stopped]);
      if (outcome === STOPPED)
        send({
          ...item,
          stage: 'cancelled',
          detail: `Cancelled while waiting for ${owner.name}, which shows the result`,
          done: true,
          result: 'skipped',
        });
      else if (outcome)
        send({
          ...item,
          stage: outcome.stage,
          result: outcome.result,
          detail: [outcome.detail, `updated by ${owner.name}`].filter(Boolean).join(' · '),
          done: true,
          sharedFrom: owner,
        });
      else
        send({
          ...item,
          stage: 'cancelled',
          detail: `${owner.name} stopped before updating it; start it again in a new set to finish it`,
          done: true,
          result: 'skipped',
        });
    };
    const mirrors = [];
    for (const number of groups) {
      const claim = member.claim(claimKey(instance, number));
      if (!claim.owned) {
        mirrors.push(mirrorGroup(number, claim));
        continue;
      }
      groupClaims.set(number, claim);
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
    }
    const fromTasks = {};
    // Undecided, so a set showing the group says this set stopped before updating it.
    const cancelledBeforeRead = (number, kind) =>
      send({
        type: 'sctask_item',
        sctask: number,
        kind,
        stage: 'cancelled',
        detail: `Cancelled before the ${groupNoun(kind)} was read`,
        done: true,
        result: 'skipped',
      });
    for (const number of groups.filter(number => groupClaims.has(number))) {
      const kind = groupKind[number];
      if (controller.signal.aborted) {
        cancelledBeforeRead(number, kind);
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
        // A Stop during the read fails it ("Run cancelled"); that is the set stopping, not the group's error, which
        // its claim would settle as decided and every set showing the group would mirror as "updated by" this one.
        if (controller.signal.aborted) {
          cancelledBeforeRead(number, kind);
          continue;
        }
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
    // A group is finalized as soon as its own AVITs are reviewed, without waiting for the rest of the set.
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
    // Records another set holds are reviewed last: this set does its own work first, and by the time it reaches
    // those they are usually decided, so it shows that result without waiting.
    const held = new Set(all.filter(avit => member.holder(claimKey(instance, avit))));
    const queue = [...all.filter(avit => !held.has(avit)), ...held];
    // The AVITs whose update (resolve, close-removed, fix PR, Semgrep tuning) has begun in this set. An error before
    // that changed nothing in ServiceNow and may come from this set's own settings, so a waiting set may review the
    // AVIT itself; an error after it may have half-updated the AVIT, so it stays this AVIT's result for every set.
    const updating = new Set();
    // Updates from every set share one lane; an update waiting for it says so instead of looking stuck.
    const laneFor = avit => (work, options) => {
      if (writeback.active)
        send({ type: 'avit_item', avit, stage: 'resolving', detail: WAITING_FOR_LANE });
      return writeback(() => {
        updating.add(avit);
        return work();
      }, options);
    };
    const reviewInSet = async avit => {
      await reviewRecord(member, claimKey(instance, avit), {
        item: { type: 'avit_item', avit },
        mirrored: MIRRORED_FIELDS,
        endings: ENDINGS,
        slots: reviewSlots,
        signal: controller.signal,
        stopped,
        send,
        final: () => finals.get(avit),
        retryable: ending => ending.stage === 'error' && !updating.has(avit),
        review: () =>
          reviewOne(avit, {
            settings,
            message,
            semgrep,
            missingSemgrepToken,
            env,
            scmEnv: scm.env,
            instance,
            profile,
            signal: controller.signal,
            send,
            writeback: laneFor(avit),
            organization,
          }),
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
    };
    try {
      await mapBounded(queue, reviewInSet, {
        concurrency: execution.maxConcurrency,
        signal: controller.signal,
      });
    } catch (error) {
      if (!controller.signal.aborted) throw error;
    } finally {
      await groupTail;
      await Promise.all(mirrors);
    }
    for (const avit of all.filter(avit => !finals.has(avit)))
      send({
        type: 'avit_item',
        avit,
        stage: 'cancelled',
        detail: CANCELLED_BEFORE_STARTING,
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

  /**
   * A kept review by id (pending-writebacks.cjs), or a 404 when it was retried, discarded, expired or never kept, or
   * belongs to another scope than the one shown now.
   */
  function keptReview(id) {
    const entry = pending.get(id);
    if (!work.owns(entry))
      throw Object.assign(
        new HttpError(
          'This kept review is no longer available: it was already updated, discarded, or expired.',
          404,
        ),
        { code: 'writeback_missing' },
      );
    return entry;
  }

  /**
   * Checks, before anything runs, that a kept review can be retried with the page's session-only ServiceNow values
   * (or the saved config) and AWS profile, as a set uses them: it must still be kept (404 writeback_missing), and
   * ServiceNow must be set to the instance it was reviewed for (409 instance_mismatch), because resolve finds the
   * AVIT by number on whichever instance it is given. A review whose update is already on the AVIT is never retried
   * (409 already_updated: discard it), and one whose earlier PATCH may have been applied only when the page says the
   * user confirmed it (409 outcome_unknown without `confirmed: true`), whatever list the page last drew.
   *
   * Then it takes the AVIT's record claim for `owner` ({ runId, name }: how sets and a person's writes name the
   * retry while it holds the AVIT), so no set reviews or updates the AVIT while it is retried. While a set holds the
   * AVIT it refuses with 409 record_in_review_set instead of waiting: that set's newer review replaces the kept one
   * once it reaches ServiceNow. Returns what retryWriteback takes; release(prepared) gives the claim back unused.
   */
  function prepareRetry(message, owner = {}) {
    const entry = keptReview(message?.id);
    const described = pending.describe(entry); // the entry this retry would run, not a second read
    if (described.alreadyUpdated)
      throw Object.assign(
        new HttpError(
          `ServiceNow already has this review's update for ${entry.avit}. Discard it: a retry would add the work note or closure again.`,
          409,
        ),
        { code: 'already_updated' },
      );
    const env = cliEnv(message);
    const current = originOf(snowInstance(env));
    if (current !== entry.instance) {
      const kept = new URL(entry.instance).host;
      const now = current ? new URL(current).host : 'no instance';
      throw Object.assign(
        new HttpError(
          `This review was kept for ${kept}, but ServiceNow is now set to ${now}. Set ServiceNow back to ${kept} to retry it, or discard it.`,
          409,
        ),
        { code: 'instance_mismatch' },
      );
    }
    if (described.outcomeUnknown && message?.confirmed !== true)
      throw Object.assign(
        new HttpError(
          `ServiceNow may already have applied part of this update to ${entry.avit}. Check the AVIT, then confirm the retry.`,
          409,
        ),
        { code: 'outcome_unknown' },
      );
    const member = claims.join({
      runId: owner.runId ?? null,
      name: owner.name || RETRY_OWNER,
      scope: scopeKey(entry.organization),
    });
    const claim = member.claim(claimKey(entry.instance, entry.avit));
    if (!claim.owned) {
      member.leave();
      throw Object.assign(
        new HttpError(
          `${entry.avit} is being reviewed in ${claim.owner?.name || 'another review set'}. Retry this update once that set has finished with it; a newer review that reaches ServiceNow replaces the kept one.`,
          409,
        ),
        { code: 'record_in_review_set' },
      );
    }
    return { entry, env, profile: awsProfileArgs(message), member, claim };
  }

  /** Gives back a prepared retry's claim without running it. */
  function releaseRetry(prepared) {
    prepared.claim.release(null);
    prepared.member.leave();
  }

  /**
   * Retries the ServiceNow update of one kept review prepared by prepareRetry, in the update lane every set and every
   * person's write share; `signal` takes it out of the lane while it still waits there (the Workbench is closing),
   * and an update that has started always finishes. The review is held for the whole retry, so no prune, expiry or
   * newer keep removes it, and is removed only when its update is on the AVIT (avit-review.cjs wasUpdated /
   * writtenToServiceNow); otherwise it stays kept with the attempt recorded. When it cannot be removed then, its error
   * says not to retry it. Events go to `rawSend` as avit_item steps marked writebackRetry, ending with one final step.
   *
   * The AVIT's claim settles with that final step once the update began, so a set that waited for the retry shows
   * its result and does not update the AVIT again; a retry taken out of the lane before it began settles undecided.
   * Returns { id, avit, kept, updated, stage, result, detail, outcomeUnknown } (outcomeUnknown: the review still kept
   * may already be on the AVIT, from any attempt).
   */
  async function retryWriteback({ entry, env, profile, member, claim }, rawSend, { signal } = {}) {
    let final = null,
      admitted = false;
    const send = event => {
      const stamped = { at: new Date().toISOString(), ...event };
      if (stamped.done) final = stamped;
      rawSend(stamped);
    };
    const step = (stage, detail, extra = {}) =>
      send({
        type: 'avit_item',
        avit: entry.avit,
        stage,
        detail,
        ...(entry.url ? { url: entry.url } : {}),
        writebackRetry: entry.id,
        ...extra,
      });
    pending.hold(entry.id);
    try {
      const { retryWriteback: retry } = loadReviewer();
      if (writeback.active) step('resolving', WAITING_FOR_LANE);
      let outcome;
      try {
        outcome = await writeback(
          () => {
            admitted = true;
            return retry(entry, { env, profile, send });
          },
          { signal },
        );
      } catch (error) {
        if (admitted || final) throw error;
        // Out of the lane before it began (the Workbench is closing, or the lane is full): nothing was written, and
        // the review stays kept as it was.
        const kept = pending.describe(entry.id);
        const reason = signal?.aborted
          ? 'The Workbench closed before this ServiceNow update was retried; nothing was written.'
          : `The ServiceNow update was not retried: ${error.message}`;
        step(
          'error',
          kept
            ? `${/[.!?]$/.test(reason) ? reason : `${reason}.`} The finished review is still kept.`
            : reason,
          {
            disposition: entry.disposition,
            ...(kept ? { writeback: { id: kept.id, expiresAt: kept.expiresAt } } : {}),
            done: true,
            result: 'error',
          },
        );
        return {
          id: entry.id,
          avit: entry.avit,
          kept: !!kept,
          updated: false,
          stage: 'error',
          result: 'error',
          detail: final.detail,
          outcomeUnknown: kept?.outcomeUnknown === true,
        };
      }
      if (outcome.updated) {
        try {
          pending.remove(entry.id);
        } catch (error) {
          // Left in the list, it must never be retried: that would write the work note or closure again. markUpdated
          // makes prepareRetry refuse it (in this process even when the mark cannot be written) and never throws.
          const marked = pending.markUpdated(
            entry.id,
            `ServiceNow was already updated with this review, but it could not be removed here (${error.message}). Discard it; do not retry it.`,
          );
          return {
            id: entry.id,
            avit: entry.avit,
            ...outcome,
            kept: marked !== null || !!pending.get(entry.id),
            outcomeUnknown: false,
          };
        }
      }
      // Whether the review still kept may already be on the AVIT: from any attempt, not only this one.
      const outcomeUnknown = !!outcome.kept && pending.describe(entry.id)?.outcomeUnknown === true;
      return { id: entry.id, avit: entry.avit, ...outcome, outcomeUnknown };
    } finally {
      pending.release(entry.id);
      claim.release(admitted ? decided(final) : null);
      member.leave();
    }
  }

  /** Deletes a kept review without updating ServiceNow. */
  function discardWriteback(id) {
    keptReview(id);
    pending.remove(id);
  }

  // Expired kept reviews go with the leftover checkouts: at each set and when the Workbench starts.
  async function retryCleanup() {
    try {
      pending.prune();
    } catch {
      /* Pruned again on the next listing. */
    }
    return cleanup.retry();
  }

  return {
    run,
    retryCleanup,
    slots: reviewSlots.limit,
    keptReviews: () => pending.list(work.owns),
    keptReview,
    prepareRetry,
    releaseRetry,
    retryWriteback,
    discardWriteback,
  };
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
