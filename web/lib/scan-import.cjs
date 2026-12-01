'use strict';

/**
 * Manual scan-report import: PDFs or supported scanner exports are parsed, redacted, triaged by the
 * Finding Review agent (or retained as unverified TRUE POSITIVE when no model is configured), written as a Finding Review report in the report
 * store, and on an explicit, confirmed second call posted to ServiceNow, DefectDojo, or SonarQube.
 * Report content is untrusted data: it is parsed without DTDs or entities, never executed, and fenced as evidence in
 * prompts. The upload itself is not kept; only redacted, bounded evidence reaches the report.
 *
 * This module only re-exports the import's public names, in their historical order, from the modules under
 * scan-import/ that own them. No module in that folder requires this one:
 * - vocabulary.cjs: the error type and refusal, shared limits, clipping and the first-use stage loader
 * - redaction.cjs: secrets in text, credential headers in raw HTTP, supporting evidence
 * - intake.cjs: detection by content and the full parse; PARSERS, its only source:format list, uses
 *   parse-code-findings.cjs (code-level scanners, SARIF, ABAP, tickets, PDF) and parse-dast-mobile.cjs
 *   (Invicti and MobSF)
 * - model-triage.cjs: the batch prompt and the verdicts the model returns
 * - report-markdown.cjs: the Finding Review report's title and Markdown
 * - write-back.cjs: AVIT and reference mappings, the Semgrep shared-review bridge and the post planners
 * - jobs.cjs: createScanImports, the job store that runs the stages and posts
 * It is kept for tests, web/scripts/bench.cjs and old imports: no production module requires it, and
 * production code imports each name from its own module (server.js takes createScanImports from jobs.cjs).
 */

const { MAX_UPLOAD, NOT_TRIAGED, ScanImportError } = require('./scan-import/vocabulary.cjs');
const { describeSecret, redactText, redactHttp } = require('./scan-import/redaction.cjs');
const { parseVerdicts, triage } = require('./scan-import/model-triage.cjs');
const { reportTitle, reportMarkdown } = require('./scan-import/report-markdown.cjs');
const {
  parseAvitMapping,
  avitTargets,
  parseReferenceMapping,
  groupTargets,
  reviewSemgrepAvit,
} = require('./scan-import/write-back.cjs');
const { parseXml } = require('./xml.cjs');
const {
  decodeUpload,
  readReport,
  detect,
  extract,
  parseScanReport,
} = require('./scan-import/intake.cjs');
const { createScanImports } = require('./scan-import/jobs.cjs');

module.exports = {
  createScanImports,
  reviewSemgrepAvit,
  parseScanReport,
  readReport,
  parseXml,
  detect,
  decodeUpload,
  extract,
  redactHttp,
  redactText,
  describeSecret,
  parseVerdicts,
  triage,
  reportMarkdown,
  reportTitle,
  parseAvitMapping,
  avitTargets,
  parseReferenceMapping,
  groupTargets,
  MAX_UPLOAD,
  NOT_TRIAGED,
  ScanImportError,
};
