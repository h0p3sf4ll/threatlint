'use strict';

/**
 * One AVIT false-positive review, from fetching the AVIT to resolving it in ServiceNow and removing every local
 * copy; avit-batch.cjs holds the queue that runs reviews side by side. createAvitReview takes the batch's CLI
 * runner, store, report writer, model override and temporary-checkout cleanup, and returns reviewOne.
 * - reviewOne: fetches the AVIT, clones its repository, plans tuning and the fix (tuningAndFixPlan), reads the
 *   Semgrep rule base, builds the prompt, runs reviewWithFollowUps, saves the report and checks that its PDF
 *   exists before anything is written.
 * - reviewWithFollowUps: the draft loop, with each draft sanitized (normalized and secrets redacted), and the
 *   prepare-fix and prepare-tuning follow-ups with their repairs.
 * - publishResolution: the only tracker and provider writes (resolve the AVIT, open the fix PR), run after the
 *   PDF exists. When ServiceNow does not complete the update, the finished review is kept (pending-writebacks.cjs),
 *   replacing any earlier kept review of the AVIT.
 * - retryWriteback: the ServiceNow update of a kept review again, without a new review or a checkout.
 *
 * scmEnv is the Workbench's source-control hand-off (scm-handoff.cjs: THREATLINT_SCM_CREDENTIALS). Only the
 * commands that reach a repository get it: `avit checkout`, `avit close-removed` and `avit fix-pr`. `avit fetch`,
 * prepare-fix, prepare-tuning and resolve never do, and no token is ever in argv.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { AGENTS } = require('./agents.cjs');
const { runModel, buildUserMessage } = require('./pipeline.cjs');
const { normalizeReviewMarkdown } = require('./finding-disposition.cjs');
const { lastLine, errorOf } = require('./python-cli.cjs');
const { redactSecrets } = require('./checkout-redaction.cjs');
const { OUTCOME_UNKNOWN } = require('./pending-writebacks.cjs');
const {
  STALLED,
  reportDisposition,
  OVERTURNED_NOTE,
  checkoutOutcome,
  tuningAndFixPlan,
  readPreparation,
  nextPreparationAction,
  readTuning,
  tuningFailureAction,
  nextTuningAction,
  resolveArgs,
  falsePositiveResolution,
  truePositivePullRequest,
  reviewGuidance,
  reviewAttachment,
  tuningRepairPrompt,
  resolveOutcome,
  avitRecordUrl,
  outcomeActions,
  terminalResult,
} = require('./avit-review-policy.cjs');

const AGENT_ID = 'appsec-findings-reviewer';
// `avit resolve` exits 6 when ServiceNow did not complete the write-back (docs/ci-templates.md#exit-codes).
const WRITE_BACK_INCOMPLETE = 6;
const KEPT_NOTE =
  'The finished review was kept: retry its ServiceNow update under “ServiceNow updates to retry”, with no new review.';
let lastAttachmentMicros = 0n;

function reviewAttachmentName(avit) {
  const now = BigInt(Date.now()) * 1000n;
  lastAttachmentMicros = now > lastAttachmentMicros ? now : lastAttachmentMicros + 1n;
  const milliseconds = new Date(Number(lastAttachmentMicros / 1000n))
    .toISOString()
    .replace(/[-:.]/g, '')
    .slice(0, -1);
  const remainder = String(lastAttachmentMicros % 1000n).padStart(3, '0');
  return `${avit}-threatlint-fp-review-${milliseconds}${remainder}Z.pdf`;
}

/**
 * Whether `avit resolve` updated ServiceNow: a false positive attached and confirmed closed (exit 0, 3, 4 or 5), or
 * a true positive at exit 0. A kept review's retry is finished then, or when writtenToServiceNow finds the update
 * already on the AVIT whatever resolve exited with.
 */
function wasUpdated(disposition, code, outcome) {
  if (disposition === 'FALSE POSITIVE')
    return [0, 3, 4, 5].includes(code) && outcome.attached && outcome.closed === true;
  return disposition === 'TRUE POSITIVE' && code === 0;
}

/**
 * Whether resolve's output confirms the update was written, whatever it exited with: the report attached and, for a
 * false positive, the closure PATCH stored (closed, or a state ServiceNow kept); for a true positive, the work note
 * added. Retrying such a review would only add the work note (and closure fields) again, so it is not kept, and a
 * kept review's retry ends with it. The lines are avit_resolve.py's (tests/test_avit_resolve.py pins them).
 */
function writtenToServiceNow(disposition, resolved, outcome) {
  if (!outcome.attached) return false;
  if (disposition === 'FALSE POSITIVE')
    return outcome.closed === true || outcome.closed === 'state not applied';
  const output = `${resolved.stdout}\n${resolved.stderr}`;
  return (
    disposition === 'TRUE POSITIVE' &&
    (!!outcome.information ||
      /^\s*✓ Work note added; AVIT left open\b/m.test(output) ||
      /^\s*! Work note added and report attached\b/m.test(output))
  );
}

// Added to the reason when resolve stopped after the report was attached, before its update was confirmed: the
// PATCH may have reached ServiceNow. pending-writebacks.cjs reads this sentence (outcomeUnknown) and the page asks
// before retrying; avit_resolve's own lost-reply errors use the same words.
const UPDATE_MAY_BE_APPLIED =
  'ServiceNow may or may not have applied this PATCH; check the record before retrying.';

/** The reason, saying the update may already be on the AVIT unless it already says so (resolve's own error may). */
function mayBeApplied(reason) {
  if (reason.includes(OUTCOME_UNKNOWN) || /may or may not have applied this [A-Z]+\b/.test(reason))
    return reason;
  return `${/[.!?]$/.test(reason) ? reason : `${reason}.`} ${UPDATE_MAY_BE_APPLIED}`;
}

/**
 * Why resolve ended before it could report its own outcome, or '' when it did: no exit code (killed by a signal,
 * such as Ctrl+C in the Workbench's terminal), or exit 1 without an ERROR: line (an uncaught exception). resolve
 * also reports a few exit-1 outcomes with a "!" line (a state ServiceNow kept, a rule not tuned); those are its own
 * unless a Python traceback follows them. ServiceNow may be partly updated either way; resolving again with the
 * same report converges.
 */
function interruption(resolved) {
  if (resolved.code === null || resolved.code === undefined)
    return `The ServiceNow update was interrupted before it finished: ${errorOf(resolved)}`;
  const output = `${resolved.stdout}\n${resolved.stderr}`;
  if (resolved.code !== 1 || /^ERROR:/m.test(output)) return '';
  const stderr = String(resolved.stderr || '').trim();
  const crashed = /^Traceback \(most recent call last\):/m.test(stderr);
  if (!crashed && /^\s*! /m.test(output)) return '';
  const reason = crashed ? stderr.split(/\r?\n/).at(-1).trim() : errorOf(resolved);
  return `The ServiceNow update stopped unexpectedly: ${reason}`;
}

function createAvitReview({ cli, store, reports, override, cleanup, pending = null }) {
  /**
   * The model review and its follow-ups: evidence and patch checks (prepare-fix), then the Semgrep tuning check
   * (prepare-tuning) and its repairs. Returns the final redacted draft, the last preparation and tuning (an invalid
   * tuning line is kept), the reason tuning was given up, and whether a repair overturned the false positive; or
   * { terminal, result } after the blocked step. Throws on a cancel or a failed check; the caller cleans up.
   */
  async function reviewWithFollowUps({
    avit,
    review,
    step,
    signal,
    env,
    profile,
    repo,
    target,
    prepareFix,
    preflightTuning,
    unavailable,
    ruleBase,
    basePath,
    draftPath,
    targetPath,
    evidence,
  }) {
    let output = await review(),
      markdown,
      count = 0,
      preparation = null,
      tuning = null;
    let confirmedDraft,
      tuningReason = '',
      overturned = false;
    const followups = { evidence: 0, patch: 0, tuning: 0 };
    /** A tuning check that threw or printed invalid output: an untuned close keeps the first confirmed draft. */
    const tuningFailed = reason => {
      const failure = tuningFailureAction({
        hasConfirmedDraft: !!confirmedDraft,
        draftDisposition: reportDisposition(markdown),
        reason,
      });
      if (failure.action === 'untuned') {
        confirmedDraft ??= { markdown, count };
        tuningReason = failure.reason;
      }
    };
    for (;;) {
      if (signal.aborted) throw new Error('Cancelled');
      ({ markdown, count } = redactSecrets(
        normalizeReviewMarkdown(output),
        repo,
        target.file_path,
        evidence,
      ));
      if (!prepareFix && !preflightTuning) break;
      fs.writeFileSync(draftPath, markdown, { mode: 0o600 });
      const draftArgs = [avit, '--report', draftPath, '--checkout', repo, '--target', targetPath];
      if (prepareFix && (!followups.tuning || overturned)) {
        const assessed = await cli(['avit', 'prepare-fix', ...draftArgs, ...profile], {
          env,
          signal,
        });
        if (signal.aborted) throw new Error('Cancelled');
        const read = readPreparation(assessed);
        preparation = read.preparation;
        if (!read.ok) throw new Error(read.message);
        const next = nextPreparationAction(preparation, followups);
        if (next.action === 'fail') throw new Error(next.message);
        if (next.action === 'follow-up') {
          const { phase, attempt } = next;
          followups[phase] = attempt;
          step('triage', next.detail, { attempt, phase, issues: next.issues });
          output = await review(next.prompt);
          continue;
        }
      }
      if (!preflightTuning || overturned) break;
      let checked;
      try {
        checked = await cli(
          [
            'avit',
            'prepare-tuning',
            ...draftArgs,
            ...(ruleBase ? ['--rule-base', basePath] : []),
            ...profile,
          ],
          { env, signal },
        );
      } catch (error) {
        if (signal.aborted) throw error;
        // Tuning problems never fail the review: a false positive closes without tuning and is logged for repair.
        tuningFailed(`Semgrep could not check the proposal. ${error.message || ''}`.trim());
        break;
      }
      if (signal.aborted) throw new Error('Cancelled');
      const read = readTuning(checked);
      // Kept even when invalid: a status or disposition it names still reaches the saved-report check.
      tuning = read.tuning;
      if (!read.valid) {
        tuningFailed(read.reason);
        break;
      }
      const next = nextTuningAction({
        tuning,
        followups,
        unavailable,
        branchDeleted: target.branch_deleted,
      });
      if (next.action === 'overturn') {
        // Re-examining the code to repair the rule established a vulnerability. Reporting it keeps the AVIT open, the
        // safe direction, so continue as a true positive with the revised report and its own evidence and fix checks.
        overturned = true;
        tuning = null;
        output += OVERTURNED_NOTE;
        step(
          'triage',
          'The Semgrep tuning revision re-examined the evidence and found a TRUE POSITIVE; continuing as a true positive (the AVIT stays open)',
          { phase: 'tuning' },
        );
        continue;
      }
      if (next.action === 'proceed') break;
      if (next.action === 'blocked')
        return {
          terminal: true,
          result: step('blocked', next.reason, { disposition: next.disposition, done: true }),
        };
      confirmedDraft ??= { markdown, count };
      if (next.action === 'give-up') {
        tuningReason = next.reason;
        break;
      }
      const { reason, attempt } = next;
      followups.tuning = attempt;
      step('triage', `Repairing Semgrep tuning (follow-up ${attempt}/2)`, {
        attempt,
        phase: 'tuning',
        issues: [reason],
      });
      try {
        output = await review(tuningRepairPrompt(reason, markdown));
      } catch (error) {
        if (signal.aborted) throw error;
        tuningReason = `${reason} The configured reviewer could not finish the repair.`;
        break;
      }
    }
    if (tuningReason) {
      ({ markdown, count } = confirmedDraft);
      markdown +=
        '\n\n**Rule tuning status**: Rule not tuned. The proposed scanner change did not pass local validation.\n';
      tuning = { disposition: 'FALSE POSITIVE', status: 'unproved' };
    }
    return { markdown, count, preparation, tuning, tuningReason, overturned };
  }

  /**
   * The write-back of one reviewed AVIT, run in the Workbench's single update lane (shared by every review set and
   * by kept-review retries) and without a signal: once ServiceNow writes start they finish, so an AVIT is never left
   * half-updated. Resolves the AVIT, records each action, then opens the fix PR for a ready true positive. Returns
   * the final step.
   *
   * The attachment name is issued once, here (or, on a retry, the kept review's own). When ServiceNow did not
   * complete the update (resolve exits 6) or resolve could not run to its end (it could not start, hit its time
   * limit, was killed, or crashed: see interruption), keepForRetry(reason, { fixPr, attachmentName }) keeps the
   * finished review and the final error says so.
   *
   * A retry of a kept review (retryWriteback) passes no checkout and `retry` ({ fixPrNotOpened, attachmentName }),
   * never opens a fix PR, and asks resolve to change nothing when a newer Threatlint report is on the AVIT. It sets
   * retry.updated to whether ServiceNow was updated (see wasUpdated); any other outcome is kept again.
   */
  async function publishResolution({
    avit,
    step,
    report,
    disposition,
    tuning,
    tuningReason,
    preparation,
    prepareFix,
    missingSemgrepToken,
    target,
    repo,
    env,
    scmEnv = {},
    profile,
    targetPath,
    keepForRetry = async () => null,
    retry = null,
  }) {
    const closing =
      tuning?.status === 'ready'
        ? 'Attaching the report, closing the AVIT, and tuning Semgrep'
        : 'Attaching the report and closing the AVIT';
    const updating =
      disposition === 'FALSE POSITIVE'
        ? closing
        : disposition === 'TRUE POSITIVE'
          ? 'Attaching the report and adding the true-positive work note'
          : 'No change for this disposition';
    step(
      'resolving',
      retry ? `Retrying the ServiceNow update with the kept review. ${updating}` : updating,
    );
    const createFixPr =
      prepareFix && preparation?.status === 'ready' && disposition === 'TRUE POSITIVE';
    // Issued here, after the resolving step and inside write-back, so names rise in write-back order. A retry reuses
    // its first attempt's name, which resolve compares with the reports already on the AVIT.
    const attachmentName = retry?.attachmentName || reviewAttachmentName(avit);
    const incomplete = async (reason, extra = {}) => {
      const kept = await keepForRetry(reason, { fixPr: createFixPr, attachmentName });
      const sentence = /[.!?]$/.test(reason) ? reason : `${reason}.`;
      // A reason that already says to discard it (a newer Threatlint report is on the AVIT) gets no note to retry.
      const note = kept && !/\bDiscard it\b/.test(reason);
      return step('error', note ? `${sentence} ${KEPT_NOTE}` : reason, {
        disposition,
        ...extra,
        ...(kept ? { writeback: kept } : {}),
        done: true,
      });
    };
    let resolved;
    try {
      resolved = await cli(
        resolveArgs({
          avit,
          report,
          attachmentName,
          unlessNewerReport: !!retry,
          repo,
          missingSemgrepToken,
          tuningReason,
          createFixPr,
          profile,
        }),
        { env },
      );
    } catch (error) {
      // resolve could not start, or was stopped at its time limit: ServiceNow may be partly updated. Running it
      // again with the same report converges, since it replaces earlier Threatlint reports first. Once it ran, its
      // output is gone, so the work note or closure may already be there.
      const started = !error?.notStarted && error?.code !== 'THREATLINT_PYTHON_NOT_FOUND';
      const reason = `The ServiceNow update did not complete: ${error.message}`;
      return incomplete(started ? mayBeApplied(reason) : reason);
    }
    const outcome = resolveOutcome(`${resolved.stdout}\n${resolved.stderr}`);
    if (tuningReason) outcome.tuningReason = tuningReason;
    if (missingSemgrepToken && disposition === 'FALSE POSITIVE' && target.code_security !== false)
      outcome.triageReason = 'Semgrep triage requires a configured API token.';
    // Each ServiceNow / Semgrep action is its own history entry before the final status.
    for (const action of outcomeActions(outcome, disposition))
      step('resolving', action.detail, { action: action.kind });
    const stopped = interruption(resolved);
    const written = writtenToServiceNow(disposition, resolved, outcome);
    const updated = wasUpdated(disposition, resolved.code, outcome) || written;
    if (retry) retry.updated = updated;
    if (resolved.code === WRITE_BACK_INCOMPLETE || stopped) {
      const reason = stopped || errorOf(resolved);
      const sentence = /[.!?]$/.test(reason) ? reason : `${reason}.`;
      // The update is on the AVIT: keeping the review would only let a retry write it again.
      if (written)
        return step(
          'error',
          `${sentence} The report and the ${disposition === 'FALSE POSITIVE' ? 'closure' : 'work note'} are already on the AVIT, so the review is not kept for a retry.`,
          { disposition, outcome, done: true },
        );
      // Stopped after attaching the report, or killed by a signal (its output may end before what it last sent):
      // the closure or work note may already be on the AVIT, so the page asks before retrying. Not when resolve
      // already reported its own error: that says what it left on the AVIT.
      const killed = resolved.code === null || resolved.code === undefined;
      const reported = /^ERROR:/m.test(`${resolved.stdout}\n${resolved.stderr}`);
      return incomplete(
        stopped && !reported && (outcome.attached || killed) ? mayBeApplied(reason) : reason,
        { outcome },
      );
    }
    // A retry is kept until its update is on the AVIT; the reason is the error an uninterrupted update would end with.
    if (retry && !updated)
      return incomplete(
        (disposition === 'FALSE POSITIVE' &&
          falsePositiveResolution({ code: resolved.code, outcome, tuning })?.detail) ||
          errorOf(resolved),
        { outcome },
      );
    if (resolved.code === 0 && retry?.fixPrNotOpened)
      step(
        'info',
        'The fix PR was not opened: the reviewed checkout is deleted after each review. Review the AVIT again to propose a fix.',
        { disposition },
      );
    if (disposition === 'FALSE POSITIVE' && resolved.code === 5) {
      // Closed with its report; the Semgrep step was logged for repair later (threatlint avit tuning-backlog).
      outcome.triageReason = `Semgrep follow-up logged for repair later: ${outcome.followUp || 'Semgrep did not confirm the scanner update.'}`;
    }
    if (disposition === 'FALSE POSITIVE') {
      const verdict = falsePositiveResolution({ code: resolved.code, outcome, tuning });
      if (verdict) return step(verdict.stage, verdict.detail, { disposition, outcome, done: true });
    }
    const pullRequest = truePositivePullRequest({
      code: resolved.code,
      disposition,
      preparation,
    });
    if (pullRequest) {
      outcome.pullRequest = pullRequest.pullRequest;
      if (pullRequest.terminal)
        return step(pullRequest.stage, pullRequest.detail, {
          disposition,
          outcome,
          done: true,
        });
      step('info', pullRequest.detail, { pullRequest: outcome.pullRequest, disposition });
    }
    if (resolved.code === 0 && createFixPr) {
      step('fix-pr', 'Opening a pull request for the proposed fix and notifying its reviewers', {
        disposition,
      });
      let proposed;
      try {
        proposed = await cli(
          [
            'avit',
            'fix-pr',
            avit,
            '--report',
            report.mdPath,
            '--checkout',
            repo,
            '--target',
            targetPath,
            '--yes',
            ...profile,
          ],
          { env: { ...env, ...scmEnv } },
        );
      } catch {
        return step(
          'error',
          'Report attached, but the fix PR command could not complete. Retry after checking the Workbench connection.',
          { disposition, outcome, done: true },
        );
      }
      let pullRequest;
      try {
        pullRequest = JSON.parse(lastLine(proposed.stdout));
      } catch {
        /* invalid output is reported below */
      }
      if (
        proposed.code !== 0 ||
        !['created', 'existing', 'skipped'].includes(pullRequest?.status)
      ) {
        return step(
          'error',
          `Report attached, but the fix PR could not be opened: ${errorOf(proposed)}`,
          { disposition, outcome, done: true },
        );
      }
      outcome.pullRequest = pullRequest;
      step(
        pullRequest.status === 'skipped' ? 'info' : 'fix-pr',
        pullRequest.reason ||
          (pullRequest.status === 'existing'
            ? 'Existing fix PR found'
            : 'Fix PR opened and reviewers notified'),
        {
          action: pullRequest.status === 'skipped' ? undefined : 'pull-request',
          pullRequest,
          disposition,
        },
      );
    }
    if (resolved.code === 0 && outcome.information)
      return step('info', outcome.information, { disposition, outcome, done: true });
    return step(
      resolved.code === 0 ? 'done' : 'error',
      resolved.code === 0
        ? 'Report attached to the AVIT in ServiceNow (not kept locally)'
        : errorOf(resolved),
      { disposition, outcome, done: true },
    );
  }

  async function reviewOne(
    avit,
    {
      settings,
      message,
      semgrep,
      missingSemgrepToken,
      env,
      scmEnv = {},
      instance,
      profile,
      signal,
      send,
      writeback,
      organization = null,
    },
  ) {
    let url = avitRecordUrl(instance, avit);
    const step = (stage, detail = '', extra = {}) =>
      send({
        type: 'avit_item',
        avit,
        stage,
        detail,
        ...(url ? { url } : {}),
        ...extra,
        ...(extra.done ? { result: terminalResult(stage, extra) } : {}),
      });
    // A newer review of this AVIT that reaches ServiceNow replaces its earlier kept review (pending-writebacks.cjs),
    // so the older one is never retried over it. A failure is only a warning: the write-back goes on.
    const supersedeKept = () => {
      if (!pending?.enabled) return;
      try {
        if (pending.supersede(avit, instance, organization) > 0)
          step(
            'info',
            `This review replaces the earlier kept review of ${avit}; that one will not be retried.`,
            { action: 'warning' },
          );
      } catch (error) {
        step('info', `The earlier kept review of ${avit} could not be removed: ${error.message}`, {
          action: 'warning',
        });
      }
    };
    let work,
      repo,
      created = null,
      sessionId = null;
    try {
      work = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-avit-'));
      repo = path.join(work, 'repo');
      step('fetching', 'Reading the AVIT from ServiceNow');
      const fetched = await cli(
        ['avit', 'fetch', avit, ...profile, '-o', path.join(work, 'avit.md')],
        { env, signal },
      );
      if (fetched.code !== 0) {
        const reason = errorOf(fetched);
        return step(/CodeSecurity view/.test(reason) ? 'out-of-scope' : 'error', reason, {
          done: true,
        });
      }
      url = avitRecordUrl(instance, avit, fs.readFileSync(path.join(work, 'avit.md'), 'utf8'));
      step('checkout', 'Cloning the AVIT repository and branch');
      const checkout = await cli(['avit', 'checkout', avit, ...profile, '--dir', repo], {
        env: { ...env, ...scmEnv },
        signal,
      });
      const cloned = checkoutOutcome(checkout);
      // AVITs from other tools often name no repository; review them from the AVIT evidence alone.
      const noRepository = cloned.kind === 'no-repository';
      if (cloned.kind === 'repository-missing') {
        // A deleted repository: verified with Azure DevOps by the CLI, then closed with no report.
        step('resolving', 'Repository not found; confirming it was deleted');
        const removed = await writeback(
          () =>
            cli(['avit', 'close-removed', avit, '--yes', ...profile], {
              env: { ...env, ...scmEnv },
            }),
          { signal },
        );
        // Closed with no report: an earlier kept review of this AVIT must not be written over the closure.
        if (removed.code === 0) supersedeKept();
        return step(
          removed.code === 0 ? 'done' : 'error',
          removed.code === 0
            ? 'Closed: repository removed (no report)'
            : `${cloned.reason} (${errorOf(removed)})`,
          { disposition: removed.code === 0 ? 'REPO REMOVED' : undefined, done: true },
        );
      }
      if (cloned.kind === 'failed') return step('error', cloned.reason, { done: true });
      if (noRepository) fs.mkdirSync(repo, { recursive: true });
      let target = {};
      try {
        target = JSON.parse(lastLine(checkout.stdout));
      } catch {
        /* the review still runs; context is in avit.md */
      }
      if (noRepository)
        step('triage', 'No repository on this AVIT; validating from its own evidence');
      else
        step(
          'triage',
          `${target.kind?.toUpperCase() || 'Finding'} in ${target.name || 'repository'} · ${target.branch || 'default branch'} · ${target.file_path || ''}`,
          { target },
        );

      sessionId = store.create(repo, true, work, organization);
      const session = store.sessions.get(sessionId);
      session.provenance = {
        provider: target.scm || null,
        repository:
          target.organization && target.name
            ? `${target.project || target.organization}/${target.name}`
            : target.name || null,
        branch: target.branch || null,
        webUrl: target.web_url || null,
        avit,
      };
      const { tuningCandidate, preflightTuning, prepareFix, unavailable, project } =
        tuningAndFixPlan(target, {
          missingSemgrepToken,
          semgrep,
          createFixPr: message.createFixPr,
        });
      const basePath = path.join(work, 'rule-base.yaml');
      // The reviewer tunes from the live scoped rule when available.
      let ruleBase = '';
      if (tuningCandidate && target.rule && !unavailable) {
        const based = await cli(
          [
            'semgrep',
            'rule-base',
            target.rule,
            '--kind',
            target.kind,
            '-o',
            basePath,
            ...(project ? ['--project', project] : []),
            ...profile,
          ],
          { env, signal },
        );
        if (based.code === 0 && fs.existsSync(basePath))
          ruleBase = fs.readFileSync(basePath, 'utf8');
      }
      const attachment = reviewAttachment(
        fs.readFileSync(path.join(work, 'avit.md'), 'utf8'),
        avit,
        target,
        ruleBase,
      );
      const guidance = reviewGuidance(avit, prepareFix, target.kind);
      const userMessage = buildUserMessage(
        repo,
        `${message.target || ''}\n${guidance}`.trim(),
        [],
        attachment,
        { avits: [avit], semgrep },
      );
      const runReview = extra =>
        runModel({
          settings,
          systemPrompt: AGENTS[AGENT_ID].systemPrompt,
          repoPath: repo,
          signal,
          override,
          purpose: 'review',
          agentId: AGENT_ID,
          userMessage: extra ? `${userMessage}\n\n${extra}` : userMessage,
          onEvent: event => {
            if (event.type === 'tool_executing')
              send({ type: 'avit_item', avit, stage: 'triage', tool: event.tool });
          },
        });
      // A stalled or overlong review is usually transient (rate limiting or overload): retry it once with a fresh process.
      const review = async extra => {
        try {
          return await runReview(extra);
        } catch (error) {
          if (signal.aborted || !STALLED.test(error?.message || '')) throw error;
          step('triage', `${error.message} Retrying the review once.`, { retry: true });
          return runReview(extra);
        }
      };
      const targetPath = path.join(work, 'reviewed-target.json');
      const draftPath = path.join(work, 'review-draft.md');
      if (prepareFix || preflightTuning)
        fs.writeFileSync(targetPath, JSON.stringify({ ...target, avit }), { mode: 0o600 });
      const followed = await reviewWithFollowUps({
        avit,
        review,
        step,
        signal,
        env,
        profile,
        repo,
        target,
        prepareFix,
        preflightTuning,
        unavailable,
        ruleBase,
        basePath,
        draftPath,
        targetPath,
        // The AVIT attachment the reviewer read: a credential quoted only in the scanner's evidence is redacted too.
        evidence: attachment.content,
      });
      if (followed.terminal) return followed.result;
      const { markdown, count, preparation, tuning, tuningReason, overturned } = followed;
      const report = await reports.save(AGENT_ID, markdown, sessionId, {
        context: organization,
      });
      const finding =
        report.findings.find(item =>
          (item.body.match(/Original finding\W*:\s*(.+)/i)?.[1] || '').toUpperCase().includes(avit),
        ) || report.findings[0];
      const disposition = tuning?.disposition || finding?.disposition || 'UNSPECIFIED';
      created = report;
      if (overturned && disposition !== 'TRUE POSITIVE') {
        return step(
          'error',
          'The reviews disagree: the Semgrep tuning revision found a TRUE POSITIVE, but a later revision did not. The AVIT was not changed.',
          { disposition, done: true },
        );
      }
      if (tuning?.status === 'ready' && fs.readFileSync(report.mdPath, 'utf8') !== markdown) {
        return step(
          'error',
          'The saved report differs from the Semgrep-validated draft. The AVIT was not changed.',
          { disposition, done: true },
        );
      }
      step(
        'reported',
        count
          ? `Report written (${count} credential value${count > 1 ? 's' : ''} redacted)`
          : 'Report written',
        { disposition },
      );
      if (!report.pdfPath)
        return step(
          'error',
          'The PDF report could not be generated (check Python 3 or THREATLINT_PYTHON); nothing was attached or closed',
          { disposition, done: true },
        );

      // A finished review whose ServiceNow update did not complete is kept (pending-writebacks.cjs), so only the
      // write-back is retried later. The copy is the redacted report and its PDF; the checkout is never kept. It
      // records the instance it was written for and its attachment name: publishResolution's, or, when cancelled
      // before the write-back, one issued now.
      // fix PR planned: computed as publishResolution does, so a cancel before the write-back keeps it too.
      const plannedFixPr =
        prepareFix && preparation?.status === 'ready' && disposition === 'TRUE POSITIVE';
      const keepForRetry = async (
        reason,
        { fixPr = plannedFixPr, attachmentName = reviewAttachmentName(avit) } = {},
      ) => {
        if (!pending?.enabled) return null;
        try {
          const kept = pending.keep({
            avit,
            mdPath: report.mdPath,
            pdfPath: report.pdfPath,
            disposition,
            url,
            instance,
            attachmentName,
            organization,
            error: reason,
            plan: {
              tuning,
              tuningReason,
              missingSemgrepToken,
              codeSecurity: target.code_security,
              fixPr,
              // A blocked or skipped fix decides the true positive's outcome after the update (see
              // truePositivePullRequest), so a retry reports it as the first attempt would have.
              preparation: disposition === 'TRUE POSITIVE' ? preparation : null,
            },
          });
          return kept && { id: kept.id, expiresAt: kept.expiresAt };
        } catch (error) {
          step('info', `The finished review could not be kept for a retry: ${error.message}`, {
            action: 'warning',
          });
          return null;
        }
      };
      let admitted = false;
      try {
        return await writeback(
          () => {
            admitted = true;
            supersedeKept();
            return publishResolution({
              avit,
              step,
              report,
              disposition,
              tuning,
              tuningReason,
              preparation,
              prepareFix,
              missingSemgrepToken,
              target,
              repo,
              env,
              scmEnv,
              profile,
              targetPath,
              keepForRetry,
            });
          },
          { signal },
        );
      } catch (error) {
        // Cancelled while waiting for the write-back slot: nothing was written, and the review is finished.
        if (admitted || !signal.aborted) throw error;
        const kept = await keepForRetry(
          'Cancelled before the ServiceNow update; nothing was written.',
        );
        return step(
          'cancelled',
          kept ? `Cancelled before the ServiceNow update. ${KEPT_NOTE}` : 'Cancelled',
          { disposition, ...(kept ? { writeback: kept } : {}), done: true },
        );
      }
    } catch (error) {
      return step(
        signal.aborted ? 'cancelled' : 'error',
        signal.aborted ? 'Cancelled' : error.message,
        { done: true },
      );
    } finally {
      // The checkout is a copy of another team's source and may hold live secrets. The report is kept only in
      // ServiceNow, or, when its update did not complete, as a copy in the kept-review store until it is retried.
      try {
        if (created) reports.remove(created);
      } catch {
        step('info', 'Local report cleanup needs attention. The batch will continue.', {
          action: 'cleanup-warning',
        });
      }
      if (sessionId) {
        store.sessions.delete(sessionId);
        try {
          store.save();
        } catch {
          step('info', 'Workspace history cleanup could not be saved. The batch will continue.', {
            action: 'cleanup-warning',
          });
        }
      }
      if (work) {
        const result = await cleanup.cleanup(work);
        if (!result.removed)
          step(
            'info',
            result.scheduled
              ? 'The temporary checkout is locked or cannot be removed. Cleanup is queued for retry on the next run or app launch; the batch will continue.'
              : `The temporary checkout could not be removed or queued for cleanup. Remove it when it is no longer locked: ${work}. The batch will continue.`,
            { action: 'cleanup-warning' },
          );
      }
    }
  }

  /**
   * Retries only the ServiceNow update of a kept review (an entry from pending-writebacks.cjs get()): `avit resolve`
   * with the kept report and PDF, the attachment name and flags of the first attempt and --unless-newer-report,
   * without a checkout, so no fix PR is opened and Semgrep clones the AVIT branch itself. Events go to `send` as
   * avit_item steps marked with writebackRetry.
   * Returns { kept, updated, stage, result, detail }, from the final step. updated is true only when ServiceNow was
   * updated (wasUpdated); the caller then removes the entry, and the final step is the outcome an uninterrupted
   * update would have ended with, an unvalidated fix included. Any other outcome records the attempt on the entry,
   * and kept says whether it is still kept.
   */
  async function retryWriteback(entry, { env, profile = [], send }) {
    const { avit, disposition, plan } = entry;
    let final = null;
    const step = (stage, detail = '', extra = {}) => {
      const event = {
        type: 'avit_item',
        avit,
        stage,
        detail,
        ...(entry.url ? { url: entry.url } : {}),
        writebackRetry: entry.id,
        ...extra,
        ...(extra.done ? { result: terminalResult(stage, extra) } : {}),
      };
      if (event.done) final = event;
      return send(event);
    };
    let kept = false,
      unrecorded = '';
    const attempt = {
      fixPrNotOpened: plan.fixPr,
      attachmentName: entry.attachmentName,
      updated: false,
    };
    const resolution = publishResolution({
      avit,
      step,
      report: { mdPath: entry.mdPath, pdfPath: entry.pdfPath },
      disposition,
      tuning: plan.tuning,
      tuningReason: plan.tuningReason,
      // Only a blocked or skipped fix is kept (pending-writebacks.cjs), so no fix PR can follow; prepareFix
      // false also rules it out.
      preparation: plan.preparation,
      prepareFix: false,
      missingSemgrepToken: plan.missingSemgrepToken,
      target: { code_security: plan.codeSecurity },
      repo: null,
      env,
      profile,
      targetPath: null,
      keepForRetry: async reason => {
        try {
          const recorded = pending?.recordFailure(entry.id, reason);
          kept = !!recorded;
          return recorded && { id: recorded.id, expiresAt: recorded.expiresAt };
        } catch (error) {
          unrecorded = reason; // said in the final step, since the kept review could not record it
          throw error;
        }
      },
      retry: attempt,
    });
    try {
      await resolution;
    } catch (error) {
      // Recording the failure (or a step) threw: end the card anyway, so no page shows the retry as still running.
      if (!final) {
        const head = `The retry could not finish: ${error.message}`;
        const sentence = /[.!?]$/.test(head) ? head : `${head}.`;
        step('error', unrecorded ? `${sentence} ${unrecorded}` : head, { disposition, done: true });
      }
      throw error;
    }
    return {
      kept,
      updated: attempt.updated,
      stage: final?.stage || 'error',
      result: final?.result || 'error',
      detail: final?.detail || '',
    };
  }

  return { reviewOne, retryWriteback };
}

module.exports = { createAvitReview, WRITE_BACK_INCOMPLETE, KEPT_NOTE };
