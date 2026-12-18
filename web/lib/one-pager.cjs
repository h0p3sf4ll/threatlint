'use strict';

/**
 * The one-page PDF summary that accompanies every Finding Review PDF report sent to a tracker.
 * A Threat Model or an AppSec Architecture Review gets one page for the whole review in the same layout,
 * and so does a specialist security review (auth, API, IaC, secrets…) when no finding is named.
 * The Python package renders it (threatlint/one_pager.py), so the CLI, headless runs, and the Workbench share one layout.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { HttpError } = require('./http.cjs');

const PREFIX = '[ONE PAGER SUMMARY] ';
const PDF_TYPE = 'application/pdf';
const FINDING_ID = /^[A-Z][A-Z0-9]*-\d+$/;
// Agents whose report gets one summary page for the whole review, and the `--review` kind of
// that page. The reader (web/public/workbench-reports.js) and threatlint/review_one_pager.py
// name the same agents (web/tests/one-pager.test.cjs).
const REVIEW_KINDS = new Map([
  ['appsec-threat-modeler', 'threat-model'],
  ['appsec-architecture-reviewer', 'architecture-review'],
]);
const WHOLE_REVIEW_ONLY = 'A Threat Model or Architecture Review has one page for the whole review';
// Specialists whose report gets the whole-review page (`--review security-review`) when no finding is
// named; a named finding still gets its own page. SECURITY_REVIEWERS in threatlint/review_one_pager.py
// and the reader's SECURITY_REVIEW_ONE_PAGER name the same agents (web/tests/one-pager.test.cjs).
const SECURITY_REVIEW = 'security-review';
const SECURITY_REVIEWERS = Object.freeze([
  'appsec-ai-security-reviewer',
  'appsec-api-security-reviewer',
  'appsec-auth-reviewer',
  'appsec-business-logic-reviewer',
  'appsec-chain-analyst',
  'appsec-cicd-auditor',
  'appsec-client-security-reviewer',
  'appsec-code-reviewer',
  'appsec-crypto-reviewer',
  'appsec-dependency-auditor',
  'appsec-iac-reviewer',
  'appsec-privacy-reviewer',
  'appsec-runtime-reviewer',
  'appsec-secrets-scanner',
  'appsec-secure-codegen-reviewer',
  'appsec-vulnerability-scanner',
  'appsec-xshell-detector',
]);
const PAGE_KINDS = new Set([...REVIEW_KINDS.values(), SECURITY_REVIEW]);
// A review with no structured finding still has a page when it says it found nothing material: the
// same pattern as _NO_MATERIAL in src/threatlint/review_one_pager.py and NO_MATERIAL_FINDINGS in
// web/public/workbench-reports.js (web/tests/one-pager.test.cjs keeps all three equal).
const NO_MATERIAL =
  /^(?![ \t]*>)(?:.*(?:\bno material (?:findings|threats|security regressions)\b|\bno chains in the supplied findings\b|\*\*(?:threats|findings) reviewed\*\*(?::|[ \t]*[—–-])[ \t]*(?:0|none)\b)|[ \t]{0,3}#{2,6}[ \t]+(?:\S[^\n]*?[ \t])?(?:risk[ \t]+level|overall[ \t]+risk)[ \t]*\r?\n(?:[ \t]*\r?\n)*[ \t]*(?:\*\*)?(?:clean|no chains)\b|[ \t]*(?:[-*+][ \t]+)?(?:\*\*[ \t]*)?(?:[^\s*:][^*\n:]*?)?\b(?:risk|security|exposure)[ \t]+level(?:\*\*)?[ \t]*(?::|[—–]|-(?=[ \t])|is\b)(?:\*\*)?[ \t]*(?:\*\*)?(?:clean|no chains)\b)/im;

/** The `--review` kind when an agent's report gets one page for the whole review and none per finding, else ''. */
function reviewKind(agentId) {
  return REVIEW_KINDS.get(agentId) || '';
}

/** The `--review` kind of the page an agent's report gets when no finding is named, else '' (a finding's page). */
function summaryKind(agentId) {
  return reviewKind(agentId) || (SECURITY_REVIEWERS.includes(agentId) ? SECURITY_REVIEW : '');
}

/** `[ONE PAGER SUMMARY] <report name>.pdf`, so the pair sorts and reads together. */
function attachmentName(reportName) {
  return `${PREFIX}${path.basename(reportName).replace(/\.(?:docx|pdf)$/i, '')}.pdf`;
}

/**
 * Renders the summary of one finding in a saved Markdown report, or, with a review kind from reviewKind(),
 * the page for the whole Threat Model or Architecture Review, whatever its header says (a consolidated
 * multi-worker report included). options: { avit, findingId, review, signal, runCli }.
 * Throws an HttpError when the PDF cannot be produced, so callers attach nothing rather than a report alone.
 */
async function render(
  mdPath,
  {
    avit = '',
    findingId = '',
    review = '',
    signal,
    runCli = require('./python-cli.cjs').runCli,
  } = {},
) {
  if (!mdPath || !fs.existsSync(mdPath))
    throw Object.assign(
      new HttpError('The Markdown report for the one-page summary is unavailable', 409),
      { code: 'one_pager_markdown_unavailable' },
    );
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-one-pager-'));
  const out = path.join(directory, 'summary.pdf');
  try {
    const args = ['one-pager', mdPath, out];
    if (avit) args.push('--avit', String(avit));
    // A whole-review page names no finding.
    if (PAGE_KINDS.has(review)) args.push('--review', review);
    else if (findingId && FINDING_ID.test(findingId)) args.push('--finding', findingId);
    const result = await runCli(args, { signal });
    const content = result.code === 0 && fs.existsSync(out) ? fs.readFileSync(out) : null;
    if (!content || content.subarray(0, 5).toString() !== '%PDF-') {
      const reason =
        String(result.stderr || result.stdout || '')
          .trim()
          .split(/\r?\n/)
          .filter(Boolean)
          .pop() || 'no output';
      // Exit 3: the report has no structured finding, so there is nothing to summarize.
      throw Object.assign(
        new HttpError(
          `The one-page summary could not be generated, so nothing was posted: ${reason.replace(/^ERROR:\s*/, '').slice(0, 300)}`,
          result.code === 3 ? 409 : 500,
        ),
        result.code === 3 ? { code: 'one_pager_no_findings' } : {},
      );
    }
    return content;
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

/** The attachment object ({ name, content, type }) for a report attachment name. */
async function attachment(mdPath, wordName, options = {}) {
  return { name: attachmentName(wordName), content: await render(mdPath, options), type: PDF_TYPE };
}

/** As attachment(), but null for a narrative-only report that has no finding to summarize. */
async function optionalAttachment(mdPath, wordName, options = {}) {
  try {
    return await attachment(mdPath, wordName, options);
  } catch (error) {
    if (error.code === 'one_pager_no_findings') return null;
    throw error;
  }
}

/**
 * Why render() failed, so a caller can say what fixes it: 'python' when Python could not run the
 * renderer (not found, could not start, or without the threatlint package), 'markdown' when the saved
 * report's Markdown is gone, 'no-findings' when the report has no structured finding (exit 3), and
 * 'cli' for any other reason the renderer gave.
 */
function failureKind(error) {
  if (error?.code === 'one_pager_no_findings') return 'no-findings';
  if (error?.code === 'one_pager_markdown_unavailable') return 'markdown';
  const message = String(error?.message || '');
  if (
    error?.code === 'THREATLINT_PYTHON_NOT_FOUND' ||
    /^Python (?:could not start|was not found)\b/.test(message) ||
    /\bNo module named '?threatlint\b/.test(message)
  )
    return 'python';
  return 'cli';
}

module.exports = {
  PREFIX,
  PDF_TYPE,
  WHOLE_REVIEW_ONLY,
  REVIEW_AGENTS: Object.freeze([...REVIEW_KINDS.keys()]),
  SECURITY_REVIEWERS,
  NO_MATERIAL,
  attachmentName,
  reviewKind,
  summaryKind,
  render,
  attachment,
  optionalAttachment,
  failureKind,
};
