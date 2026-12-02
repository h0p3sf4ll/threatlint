'use strict';

/**
 * The scan-report sources the Workbench imports, as one frozen literal: what each source is called and what the
 * report renderers decide from it. This module requires nothing, does no I/O and holds no parsers, hosts or
 * credentials. Parsing stays in the modules under scan-import/: PARSERS (in scan-import/intake.cjs) is the only list
 * of source:format pairs and detect() keeps the detection order.
 *
 * label and writeBack are routing data: something downstream chooses a path from them. The other fields are copied
 * verbatim into reports and prompts, or choose their wording, and the goldens (tests/scan-source-golden.test.cjs)
 * pin the result; selectable and sarifChoice decide only which sources the Report format select and the SARIF hint
 * offer:
 *   label        report.source.scanner, the job title, the "Original finding" scanner and, when a finding has no
 *                scanner of its own, its "**Scanner origin**". routes/triage.cjs and public/workbench-reports.js
 *                choose the false-positive tuning path (and the SonarQube credential) from that origin by pattern
 *                (SonarQube, Semgrep, or an exact scanner name), so a label must not match another scanner's tuning
 *                pattern ("SonarQube SARIF" would be sent to SonarQube).
 *   titleLabel   the scanner named in the report title.
 *   subject      what the report is about: 'app' (the parser returns parsed.app with name and platform), 'host'
 *                (parsed.host) or 'target' (parsed.target).
 *   scannerNeutral  the upload is a scanner-neutral document: the Input line names the label without a format.
 *   reportsScannerConfirmation  every finding says whether the scanner confirmed it, even without a URL.
 *   selectable   listed in the Workbench "Report format" select (public/index.html #scanimport-source).
 *   sarifChoice  the SARIF hint accepts this source: exactly the ids sarifSource() and the ABAP XLSX can return.
 *   promptDescription  "from a <promptDescription> the user uploaded" in the triage prompt.
 *   scannerLine  the report's "**Scanner**:" line.
 *   residualRisk the report's Residual Risk sentence, or null for the static-findings default.
 *   sarifTarget  the extracted target of a vendor SARIF report, or null for 'SARIF results'.
 *   writeBack    the findings tool this import may post back to without references: a literal, only
 *                defectdojo -> 'dojo' and sonarqube -> 'sonar'. An unknown or prototype-key source has none.
 *
 * Lookups go through sourceEntry(), backed by a Map, because job.source comes from the persisted index and hints
 * come from HTTP and MCP: '__proto__' or 'constructor' must never find an entry.
 */

const entry = fields => Object.freeze(fields);

const SCAN_SOURCES = Object.freeze([
  entry({
    id: 'invicti',
    label: 'Invicti',
    titleLabel: 'Invicti DAST',
    subject: 'host',
    scannerNeutral: false,
    reportsScannerConfirmation: true,
    selectable: true,
    sarifChoice: false,
    promptDescription: 'Invicti DAST report',
    scannerLine: 'Invicti DAST',
    residualRisk:
      'DAST results reflect the scanned deployment at scan time; proxies, WAF and production configuration may differ from source.',
    sarifTarget: null,
    writeBack: null,
  }),
  entry({
    id: 'mobsf',
    label: 'MobSF',
    titleLabel: 'MobSF',
    subject: 'app',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: false,
    promptDescription: 'MobSF mobile static analysis report',
    scannerLine: 'MobSF (mobile static analysis)',
    residualRisk:
      'MobSF results are static; runtime behaviour, server-side controls, and obfuscated code were not observed.',
    sarifTarget: null,
    writeBack: null,
  }),
  entry({
    id: 'defectdojo',
    label: 'DefectDojo',
    titleLabel: 'DefectDojo',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: false,
    promptDescription: 'DefectDojo findings export report',
    scannerLine: 'DefectDojo (aggregated scanner findings)',
    residualRisk: null,
    sarifTarget: null,
    writeBack: 'dojo',
  }),
  entry({
    id: 'sonarqube',
    label: 'SonarQube',
    titleLabel: 'SonarQube',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: false,
    promptDescription: 'SonarQube issues/hotspots export report',
    scannerLine: 'SonarQube (static analysis)',
    residualRisk: null,
    sarifTarget: null,
    writeBack: 'sonar',
  }),
  entry({
    id: 'generic',
    label: 'Scanner PDF',
    titleLabel: 'Scanner PDF',
    subject: 'target',
    scannerNeutral: true,
    reportsScannerConfirmation: false,
    selectable: false,
    sarifChoice: false,
    promptDescription: 'scanner PDF',
    scannerLine: 'Generic scanner PDF',
    residualRisk:
      'PDF extraction depends on the report layout and text layer. Compare the extracted findings with the original report before relying on their completeness.',
    sarifTarget: null,
    writeBack: null,
  }),
  entry({
    id: 'semgrep',
    label: 'Semgrep',
    titleLabel: 'Semgrep',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: false,
    promptDescription: 'Semgrep static analysis',
    scannerLine: 'Semgrep',
    residualRisk: null,
    sarifTarget: null,
    writeBack: null,
  }),
  entry({
    id: 'trivy',
    label: 'Trivy',
    titleLabel: 'Trivy',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: false,
    promptDescription: 'Trivy scan',
    scannerLine: 'Trivy',
    residualRisk: null,
    sarifTarget: null,
    writeBack: null,
  }),
  entry({
    id: 'sarif',
    label: 'SARIF',
    titleLabel: 'SARIF',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: true,
    promptDescription: 'SARIF scanner results',
    scannerLine: 'SARIF',
    residualRisk: null,
    sarifTarget: null,
    writeBack: null,
  }),
  entry({
    id: 'codesonar',
    label: 'CodeSonar',
    titleLabel: 'CodeSonar',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: true,
    promptDescription: 'CodeSonar static analysis (SARIF)',
    scannerLine: 'CodeSonar (static analysis)',
    residualRisk: null,
    sarifTarget: 'CodeSonar analysis',
    writeBack: null,
  }),
  entry({
    id: 'datadog-saist',
    label: 'Datadog SAIST',
    titleLabel: 'Datadog SAIST',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: true,
    promptDescription: 'Datadog SAIST AI-native SAST (SARIF)',
    scannerLine:
      'Datadog SAIST (AI-native SAST; its AI validation is a scanner opinion, not a verdict)',
    residualRisk: null,
    sarifTarget: 'Datadog SAIST scan',
    writeBack: null,
  }),
  entry({
    id: 'owasp-abap',
    label: 'OWASP ABAP Code Scanner',
    titleLabel: 'OWASP ABAP Code Scanner',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: true,
    sarifChoice: true,
    promptDescription: 'OWASP ABAP Code Scanner (SAP ABAP static analysis)',
    scannerLine: 'OWASP ABAP Code Scanner (pattern-based; matched lines need data-flow review)',
    residualRisk: null,
    sarifTarget: 'OWASP ABAP Code Scanner',
    writeBack: null,
  }),
  entry({
    id: 'tickets',
    label: 'Tracker tickets',
    titleLabel: 'Tracker tickets',
    subject: 'target',
    scannerNeutral: false,
    reportsScannerConfirmation: false,
    selectable: false,
    sarifChoice: false,
    promptDescription: 'issue tracker tickets',
    scannerLine: 'Tracker tickets (scanner origin per finding)',
    residualRisk: null,
    sarifTarget: null,
    writeBack: null,
  }),
]);

const BY_ID = new Map(SCAN_SOURCES.map(item => [item.id, item]));

/** The catalog entry for a source id, or undefined for anything else (including prototype keys). */
const sourceEntry = id => (typeof id === 'string' ? BY_ID.get(id) : undefined);

/** Every source id, in catalog order. */
const sourceIds = () => SCAN_SOURCES.map(item => item.id);

module.exports = { SCAN_SOURCES, sourceEntry, sourceIds };
