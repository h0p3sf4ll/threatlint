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
 *   PDF exists.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { AGENTS } = require('./agents.cjs');
const { runModel, buildUserMessage } = require('./pipeline.cjs');
const { normalizeReviewMarkdown } = require('./finding-disposition.cjs');
const { lastLine, errorOf } = require('./python-cli.cjs');
const { redactSecrets } = require('./checkout-redaction.cjs');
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

const AGENT_ID = 'appsec-fp-reviewer';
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

function createAvitReview({ cli, store, reports, override, cleanup }) {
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
   * The write-back of one reviewed AVIT, run in the Workbench's single update lane (shared by every review set) and
   * without a signal: once ServiceNow writes start they finish, so an AVIT is never left half-updated. Resolves the
   * AVIT, records each action, then opens the fix PR for a ready true positive. Returns the final step.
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
    profile,
    targetPath,
  }) {
    const closing =
      tuning?.status === 'ready'
        ? 'Attaching the report, closing the AVIT, and tuning Semgrep'
        : 'Attaching the report and closing the AVIT';
    step(
      'resolving',
      disposition === 'FALSE POSITIVE'
        ? closing
        : disposition === 'TRUE POSITIVE'
          ? 'Attaching the report and adding the true-positive work note'
          : 'No change for this disposition',
    );
    const createFixPr =
      prepareFix && preparation?.status === 'ready' && disposition === 'TRUE POSITIVE';
    const resolved = await cli(
      resolveArgs({
        avit,
        report,
        // Issued here, after the resolving step and inside write-back, so names rise in write-back order.
        attachmentName: reviewAttachmentName(avit),
        repo,
        missingSemgrepToken,
        tuningReason,
        createFixPr,
        profile,
      }),
      { env },
    );
    const outcome = resolveOutcome(`${resolved.stdout}\n${resolved.stderr}`);
    if (tuningReason) outcome.tuningReason = tuningReason;
    if (missingSemgrepToken && disposition === 'FALSE POSITIVE' && target.code_security !== false)
      outcome.triageReason = 'Semgrep triage requires a configured API token.';
    // Each ServiceNow / Semgrep action is its own history entry before the final status.
    for (const action of outcomeActions(outcome, disposition))
      step('resolving', action.detail, { action: action.kind });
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
          { env },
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
      instance,
      profile,
      signal,
      send,
      writeback,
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
        env,
        signal,
      });
      const cloned = checkoutOutcome(checkout);
      // AVITs from other tools often name no repository; review them from the AVIT evidence alone.
      const noRepository = cloned.kind === 'no-repository';
      if (cloned.kind === 'repository-missing') {
        // A deleted repository: verified with Azure DevOps by the CLI, then closed with no report.
        step('resolving', 'Repository not found; confirming it was deleted');
        const removed = await writeback(
          () => cli(['avit', 'close-removed', avit, '--yes', ...profile], { env }),
          { signal },
        );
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

      sessionId = store.create(repo, true, work);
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
      const report = await reports.save(AGENT_ID, markdown, sessionId);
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

      return await writeback(
        () =>
          publishResolution({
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
            profile,
            targetPath,
          }),
        { signal },
      );
    } catch (error) {
      return step(
        signal.aborted ? 'cancelled' : 'error',
        signal.aborted ? 'Cancelled' : error.message,
        { done: true },
      );
    } finally {
      // The checkout is a copy of another team's source and may hold live secrets. The report is kept only in ServiceNow.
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

  return { reviewOne };
}

module.exports = { createAvitReview };
