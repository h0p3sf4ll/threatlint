'use strict';

/**
 * The decisions and texts of one AVIT false-positive review, with no I/O: how a stalled review, a report's
 * disposition and `avit resolve` output are read, how untrusted text is fenced in a prompt, and which history
 * entries and progress bucket an outcome gets. avit-batch.cjs runs the review; this module only decides.
 */

const servicenow = require('./servicenow.cjs');

// A model error that marks a stalled or overlong review; the review retries such an error once.
const STALLED = /^(?:Claude Code (?:stalled|did not finish)|.* did not finish within \d+ minutes)/;

/** The report's own binary disposition, read when Semgrep cannot classify the draft. */
function reportDisposition(markdown) {
  return (
    /\*\*Disposition\*\*\s*:\s*(FALSE POSITIVE|TRUE POSITIVE)/i
      .exec(markdown || '')?.[1]
      ?.toUpperCase() || ''
  );
}

// Matches src/threatlint/avit_headless.py OVERTURNED_NOTE.
const OVERTURNED_NOTE =
  '\n\n**Disposition history**: The first review proposed FALSE POSITIVE, but its Semgrep tuning did not pass ' +
  'validation. Re-examining the code to repair the rule established a TRUE POSITIVE, so Threatlint reports a true positive and leaves the AVIT open.\n';

// Like fence() in data/scripts/_chat_content.py: untrusted text cannot close its envelope early, in any case or spacing.
const escapeClosing = (text, name) =>
  String(text).replace(new RegExp(`<\\s*/\\s*${name}\\s*>`, 'gi'), `</${name}-escaped>`);

// Keep the fixture visible to the repair model even when a long YAML proposal fills the report excerpt.
function tuningRepairContext(markdown, reason) {
  const fixture = /^\*\*Tuned rule fixtures\*\*:[ \t]*\n+```\w*\n([\s\S]*?)\n```/m.exec(markdown);
  if (!fixture) return markdown.slice(0, 60_000);
  const cited = (reason.match(/\b\d+\b/g) || []).slice(0, 40).map(Number);
  const lines = fixture[1].split('\n');
  const excerpt = lines
    .flatMap((line, i) => {
      const number = i + 1;
      if (lines.length > 100 && i >= 50 && !cited.some(hit => Math.abs(number - hit) <= 2))
        return [];
      return [`${number} | ${line.slice(0, 350)}`];
    })
    .join('\n');
  return `Line-numbered prior fixture (numbers are for reference only)\n${excerpt}\n\n${markdown.slice(0, 60_000)}`;
}

/** What `threatlint avit resolve` reported, from its output lines. */
function resolveOutcome(output) {
  const text = String(output);
  return {
    attached: /^\s*✓ (?:Attached .+|.+ is already attached)\s*$/m.test(text),
    replaced: Number(
      text.match(/^\s*✓ Removed (\d+) earlier Threatlint report files? for /m)?.[1] || 0,
    ),
    closed: /^\s*✓ Closed as false positive\b/m.test(text)
      ? true
      : /ServiceNow kept state/.test(text)
        ? 'state not applied'
        : false,
    leftOpen: /AVIT left open/.test(text),
    information:
      text.match(
        /^\s*INFO: (AVIT is already closed in ServiceNow; work note added and report attached\.)\s*$/m,
      )?.[1] || '',
    semgrep: (
      text.match(
        /^\s*[✓!] (?:Semgrep|Rule|Tuned|Published|No open Semgrep|The live tuned rule|.*already runs |.*enabled \().*$/gm,
      ) || []
    ).map(line => line.trim()),
    tuningReason: text.match(/^\s*! Rule not tuned: (.+)$/m)?.[1] || '',
    triageReason: text.match(/^(?:BLOCKED: |\s*! )(Semgrep triage blocked: .+)$/m)?.[1] || '',
    tuned: /^\s*✓ Rule tuning verified:/m.test(text),
    followUp:
      text.match(/^\s*! Semgrep follow-up needed \(logged for repair later\): (.+)$/m)?.[1] || '',
  };
}

/** Link to the record itself when fetched, or look it up by number before fetching. */
function avitRecordUrl(instance, avit, markdown = '') {
  if (!instance || !servicenow.AVIT_PATTERN.test(avit)) return '';
  const origin = servicenow.validateInstanceUrl(instance);
  const fields = markdown.split(/^### AVIT fields\s*$/m)[1]?.split(/^### /m)[0] || '';
  const sysId = fields.match(/^\| sys_id \| ([a-f\d]{32}) \|\s*$/im)?.[1];
  const record = `${servicenow.AVIT_TABLE}.do?${sysId ? `sys_id=${sysId}` : `sysparm_query=number=${avit}`}`;
  return `${origin}/nav_to.do?uri=${encodeURIComponent(record)}`;
}

/** The history entries for what `avit resolve` did: attached, closed / note added, Semgrep ignored, rule tuned. */
function outcomeActions(outcome, disposition) {
  const actions = [];
  if (outcome.attached)
    actions.push({
      kind: 'attached',
      detail: outcome.replaced
        ? `Replaced ${outcome.replaced} earlier Threatlint report file${outcome.replaced > 1 ? 's' : ''}; PDF report attached to the AVIT`
        : 'PDF report attached to the AVIT',
    });
  if (outcome.closed === true)
    actions.push({
      kind: 'closed',
      detail: 'Closed as false positive with the Threatlint work note',
    });
  else if (outcome.closed === 'state not applied')
    actions.push({ kind: 'warning', detail: 'ServiceNow did not keep the closed state/substate' });
  if (outcome.leftOpen)
    actions.push({ kind: 'noted', detail: `Work note added; left open (${'true positive'})` });
  for (const line of outcome.semgrep || []) {
    if (/^! Rule not tuned:/.test(line)) continue; // The terminal event carries this diagnostic.
    actions.push({
      kind: line.startsWith('!')
        ? 'warning'
        : line.startsWith('✓ Rule tuning verified:')
          ? 'tuned'
          : /ignored/i.test(line)
            ? 'semgrep-ignored'
            : 'semgrep',
      detail: line.replace(/^[✓!]\s*/, 'Semgrep: '),
    });
  }
  return actions;
}

/**
 * The progress-bar bucket for an item's final event. A blocked action can coexist with a completed tracker write.
 */
function terminalResult(stage, { disposition, outcome } = {}) {
  if (stage === 'error') return 'error';
  if (stage === 'blocked') return 'blocked';
  if (['out-of-scope', 'cancelled', 'skipped'].includes(stage)) return 'skipped';
  if (disposition === 'REPO REMOVED' || outcome?.closed === true) return 'closed';
  return 'noted';
}

module.exports = {
  STALLED,
  reportDisposition,
  OVERTURNED_NOTE,
  escapeClosing,
  tuningRepairContext,
  resolveOutcome,
  avitRecordUrl,
  outcomeActions,
  terminalResult,
};
