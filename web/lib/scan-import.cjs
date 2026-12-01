'use strict';

/**
 * Manual scan-report import: PDFs or supported scanner exports are parsed, redacted, triaged by the
 * Finding Review agent (or retained as unverified TRUE POSITIVE when no model is configured), written as a Finding Review report in the report
 * store, and on an explicit, confirmed second call posted to ServiceNow, DefectDojo, or SonarQube.
 * Report content is untrusted data: it is parsed without DTDs or entities, never executed, and fenced as evidence in
 * prompts. The upload itself is not kept; only redacted, bounded evidence reaches the report.
 */

const crypto = require('node:crypto');
const { writeFileAtomic } = require('./atomic-file.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { providerRequest, redact } = require('./pipeline.cjs');
const servicenow = require('./servicenow.cjs');
const onePager = require('./one-pager.cjs');
const scanners = require('./scanners.cjs');
const { pdfLines } = require('./pdf-text.cjs');
const {
  detectPdf,
  parseInvictiPdf,
  parseMobsfPdf,
  parseGenericPdf,
} = require('./scan-import-pdf.cjs');
const { SCAN_SOURCES, sourceEntry, sourceIds } = require('./scan-sources.cjs');
const {
  environmentLimit,
  createLimiter,
  checkAbort,
  batchExecution,
} = require('./concurrency.cjs');
const BATCH_CONCURRENCY = environmentLimit('THREATLINT_BATCH_CONCURRENCY', 3, 8);

const MAX_SUPPORTING_EVIDENCE = 16_000;
const MAX_JOBS = 200;
const { reportDocument, UNAVAILABLE: DOCUMENT_UNAVAILABLE } = require('./report-document.cjs');
const {
  AGENT_ID,
  MAX_UPLOAD,
  BATCH_SIZE,
  SEVERITIES,
  NOT_TRIAGED,
  ScanImportError,
  fail,
  entryFor,
  clip,
  norm,
  stripTags,
  cweOf,
  dateOf,
  SEVERITY_RANK,
} = require('./scan-import/vocabulary.cjs');
const {
  describeSecret,
  redactText,
  redactHttp,
  redactEvidenceText,
} = require('./scan-import/redaction.cjs');
const { parseVerdicts, triage } = require('./scan-import/model-triage.cjs');
const { counts, reportTitle, reportMarkdown } = require('./scan-import/report-markdown.cjs');
const {
  parseAvitMapping,
  avitTargets,
  parseReferenceMapping,
  groupTargets,
  reviewSemgrepAvit,
} = require('./scan-import/write-back.cjs');

const { parseXml, descendants, localName, child, textOf } = require('./xml.cjs');
const zip = require('./zip.cjs');
const abapChecks = require('./abap-checks.cjs');
const {
  isMobsf,
  invictiList,
  parseInvictiXml,
  parseInvictiJson,
  parseMobsf,
  invictiFromPdf,
  mobsfFromPdf,
} = require('./scan-import/parse-dast-mobile.cjs');

const sample = rows =>
  Array.isArray(rows)
    ? rows.find(item => item && typeof item === 'object' && !Array.isArray(item))
    : null;
/** DefectDojo API v2 findings: {count, results: [...]} from /api/v2/findings/, or the results list itself. */
function dojoList(value) {
  const rows = Array.isArray(value)
    ? value
    : value && typeof value === 'object' && Array.isArray(value.results)
      ? value.results
      : null;
  const first = sample(rows);
  if (!first)
    return Array.isArray(value?.results) && 'count' in value && !rows.length ? rows : null;
  return typeof first.id === 'number' &&
    typeof first.title === 'string' &&
    first.severity !== undefined &&
    ['false_p', 'vuln_id_from_tool', 'numerical_severity', 'found_by', 'is_mitigated'].some(
      key => first[key] !== undefined,
    )
    ? rows
    : null;
}
/** SonarQube /api/issues/search or /api/hotspots/search JSON. */
function sonarLists(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const issues = Array.isArray(value.issues) ? value.issues : null,
    hotspots = Array.isArray(value.hotspots) ? value.hotspots : null;
  if (!issues && !hotspots) return null;
  const issue = sample(issues),
    hotspot = sample(hotspots);
  const issueShape =
    issue &&
    typeof issue.key === 'string' &&
    issue.rule !== undefined &&
    issue.component !== undefined;
  const hotspotShape =
    hotspot &&
    typeof hotspot.key === 'string' &&
    hotspot.component !== undefined &&
    (hotspot.vulnerabilityProbability !== undefined ||
      hotspot.securityCategory !== undefined ||
      hotspot.ruleKey !== undefined);
  if (issueShape || hotspotShape)
    return { issues: issueShape ? issues : [], hotspots: hotspotShape ? hotspots : [] };
  return !issue && !hotspot && (value.paging || value.total !== undefined)
    ? { issues: [], hotspots: [] }
    : null;
}

// ── Format detection ─────────────────────────────────────────────────────────

const isXlsx = buffer =>
  buffer[0] === 0x50 &&
  buffer[1] === 0x4b &&
  (() => {
    try {
      return zip.entries(buffer).some(entry => entry.name === 'xl/workbook.xml');
    } catch {
      return false;
    }
  })();
const ABAP_HEADERS = ['Severity', 'Title', 'File Path', 'Line Number', 'Message'];
const cellText = node =>
  node
    ? descendants(node, 't')
        .map(item => item.text)
        .join('') || node.text
    : '';
/** First worksheet's rows as strings (shared and inline strings), using the bounded ZIP reader and DTD-refusing XML parser. */
function xlsxRows(buffer) {
  const names = new Set(zip.entries(buffer).map(entry => entry.name));
  const part = name =>
    parseXml(
      zip
        .read(
          buffer,
          zip.entries(buffer).find(entry => entry.name === name),
        )
        .toString('utf8'),
    );
  const shared = names.has('xl/sharedStrings.xml')
    ? descendants(part('xl/sharedStrings.xml'), 'si').map(cellText)
    : [];
  const sheet = names.has('xl/worksheets/sheet1.xml')
    ? 'xl/worksheets/sheet1.xml'
    : [...names].filter(name => /^xl\/worksheets\/sheet\d+\.xml$/.test(name)).sort()[0];
  if (!sheet) fail('The XLSX workbook has no worksheet');
  const column = ref =>
    [...(/^[A-Z]+/.exec(ref || 'A')?.[0] || 'A')].reduce(
      (total, letter) => total * 26 + letter.charCodeAt(0) - 64,
      0,
    ) - 1;
  return descendants(part(sheet), 'row').map(row => {
    const values = [];
    for (const cell of row.children.filter(item => localName(item.name) === 'c')) {
      const value = child(cell, 'v');
      const text =
        cell.attrs.t === 's'
          ? (shared[Number(textOf(value))] ?? '')
          : cell.attrs.t === 'inlineStr'
            ? cellText(child(cell, 'is'))
            : textOf(value);
      const at = column(cell.attrs.r);
      while (values.length < at) values.push('');
      values.push(String(text ?? ''));
    }
    return values;
  });
}
function detectXlsx(buffer, hint) {
  let rows;
  try {
    rows = xlsxRows(buffer);
  } catch (error) {
    fail(error.statusCode ? error.message : `The XLSX report could not be read: ${error.message}`);
  }
  if (!ABAP_HEADERS.every((header, index) => (rows[0]?.[index] || '').trim() === header))
    fail(
      'This XLSX file is not a supported scanner report. Supported: the OWASP ABAP Code Scanner report (abap_security_scan_report.xlsx).',
    );
  checkMatch('owasp-abap', hint);
  return { source: 'owasp-abap', format: 'xlsx', document: rows };
}
const isPdf = buffer => buffer.subarray(0, 5).toString('latin1') === '%PDF-';
function checkSize(buffer) {
  if (!Buffer.isBuffer(buffer) || !buffer.length) fail('The uploaded file is empty');
  if (buffer.length > MAX_UPLOAD)
    fail(`The upload exceeds the ${MAX_UPLOAD / 1024 / 1024} MB limit`, 413);
}

/** Text from a text upload Buffer; refuses binaries (ZIP, APK/IPA) with a pointer to a supported export. PDFs go through readReport. */
function decodeUpload(buffer) {
  checkSize(buffer);
  if (isPdf(buffer)) fail('PDF reports are read with readReport (they are parsed asynchronously)');
  if (buffer[0] === 0x50 && buffer[1] === 0x4b)
    fail(
      'This file is an app package or archive. Upload the scan report as a PDF or supported XML or JSON export.',
    );
  if (buffer.includes(0))
    fail(
      'This file format could not be read. Upload a PDF scan report or a supported XML or JSON findings export.',
    );
  return buffer.toString('utf8').replace(/^\uFEFF/, '');
}

const UNSUPPORTED =
  'Threatlint could not recognize this scan report. Upload a PDF with selectable text or a supported XML or JSON findings export. Use Finding Review for SARIF or rule-based scan results.';

const MOBSF_WEB_PDF =
  'This PDF is a browser printout of a paginated results page and may be missing findings. Download the full PDF report or export the findings as JSON from the scanner.';
const checkHint = hint => {
  if (hint !== 'auto' && !sourceEntry(hint))
    fail(`source must be one of: auto, ${sourceIds().join(', ')}`);
};
// SARIF from CodeSonar or Datadog SAIST is still SARIF: choosing "SARIF" accepts it.
const SARIF_SOURCES = new Set(SCAN_SOURCES.filter(item => item.sarifChoice).map(item => item.id));
const checkMatch = (source, hint) => {
  if (hint !== 'auto' && hint !== source && !(hint === 'sarif' && SARIF_SOURCES.has(source)))
    fail('This report does not match the selected scanner. Choose Auto-detect and try again.');
};
const PDF_ADAPTERS = { invicti: parseInvictiPdf, mobsf: parseMobsfPdf };

/** Detects any supported upload (text or PDF) by content and returns its parsed document. */
async function readReport(buffer, hint = 'auto') {
  checkHint(hint);
  checkSize(buffer);
  if (isXlsx(buffer)) return detectXlsx(buffer, hint);
  if (!isPdf(buffer)) return detect(decodeUpload(buffer), hint);
  let lines;
  try {
    lines = await pdfLines(buffer);
  } catch (error) {
    fail(error.message);
  }
  if (!lines.length)
    fail(
      'The PDF has no selectable text. Run OCR on it or export a text-based report from the scanner, then upload it again.',
    );
  const source = detectPdf(lines);
  if (source === 'mobsf-web') fail(MOBSF_WEB_PDF);
  const native = PDF_ADAPTERS[source]?.(lines);
  if (native?.findings.length) {
    checkMatch(source, hint);
    return { source, format: 'pdf', document: native };
  }
  const document = parseGenericPdf(lines);
  if (
    native &&
    !document.findings.length &&
    lines.some(line =>
      /^(?:no (?:findings|vulnerabilities)(?: were (?:found|detected))?[.!]?|(?:total )?(?:findings|vulnerabilities):\s*0)$/i.test(
        line.text,
      ),
    )
  ) {
    checkMatch(source, hint);
    return { source, format: 'pdf', document: native };
  }
  if (!document.findings.length)
    fail(
      'Threatlint could not identify individual findings in this PDF. Upload the detailed scanner report with finding titles and evidence, or use a supported structured export.',
    );
  checkMatch('generic', hint);
  return { source: 'generic', format: 'pdf', document };
}

/** Detects a text report by content (never by extension) and returns its parsed document. */
function detect(text, hint = 'auto') {
  checkHint(hint);
  const trimmed = text.trimStart();
  let detected;
  if (trimmed.startsWith('<')) {
    const root = parseXml(text);
    const name = localName(root.name);
    if (
      !/invicti|netsparker/.test(name) &&
      !(
        (name === 'vulnerabilities' || name === 'scan' || name === 'report') &&
        descendants(root, 'vulnerability').length
      )
    )
      fail(UNSUPPORTED);
    detected = { source: 'invicti', format: 'xml', document: root };
  } else if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let value;
    try {
      value = JSON.parse(text);
    } catch {
      fail('The JSON report could not be parsed');
    }
    if (Array.isArray(value.threatlintFindings))
      detected = { source: 'tickets', format: 'json', document: value };
    else if (Array.isArray(value.runs) && value.version)
      detected = { source: sarifSource(value), format: 'json', document: value };
    else if (Array.isArray(value.Results) && value.SchemaVersion)
      detected = { source: 'trivy', format: 'json', document: value };
    else if (Array.isArray(value.results) && value.version && !dojoList(value))
      detected = { source: 'semgrep', format: 'json', document: value };
    else if (isMobsf(value)) detected = { source: 'mobsf', format: 'json', document: value };
    else if (sonarLists(value)) detected = { source: 'sonarqube', format: 'json', document: value };
    else if (dojoList(value)) detected = { source: 'defectdojo', format: 'json', document: value };
    else if (invictiList(value)) detected = { source: 'invicti', format: 'json', document: value };
    else fail(UNSUPPORTED);
  } else fail(UNSUPPORTED);
  checkMatch(detected.source, hint);
  return detected;
}

// ── DefectDojo and SonarQube (code-level findings) ──────────────────────────

const DOJO_SEVERITY = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
  informational: 'INFO',
};
const SONAR_SEVERITY = {
  blocker: 'CRITICAL',
  critical: 'HIGH',
  high: 'HIGH',
  major: 'MEDIUM',
  medium: 'MEDIUM',
  minor: 'LOW',
  low: 'LOW',
  info: 'INFO',
};
const lineOf = value => (/^\d{1,9}$/.test(String(value ?? '')) ? String(Number(value)) : '');

function codeFinding({
  originalId,
  rule,
  title,
  severity,
  scannerSeverity,
  description,
  remediation,
  cwe,
  file,
  line,
  classification = {},
  scanner = '',
  tuning = null,
}) {
  const filePath = redactText(String(file || ''))
    .replace(/[\n;]/g, ' ')
    .slice(0, 600);
  const lineText = lineOf(line);
  return {
    scanner,
    tuning,
    originalId: String(originalId).slice(0, 160),
    rule: redactText(String(rule || 'finding')).slice(0, 200),
    title: redactText(stripTags(title || rule || originalId)).slice(0, 200),
    severity,
    scannerSeverity: String(scannerSeverity || 'not stated').slice(0, 40),
    certainty: '',
    confirmed: false,
    url: '',
    method: '',
    parameter: '',
    request: '',
    response: '',
    passive: [],
    cwe: cweOf(cwe),
    owasp: '',
    masvs: '',
    classification: Object.fromEntries(
      Object.entries(classification)
        .filter(([, value]) => value != null && String(value).trim())
        .slice(0, 20)
        .map(([key, value]) => [key.slice(0, 40), redactText(String(value)).slice(0, 200)]),
    ),
    remediation: clip(redactText(stripTags(remediation)), 3000),
    description: clip(redactText(stripTags(description)), 3000),
    files: filePath ? [{ path: filePath, lines: lineText ? [lineText] : [] }] : [],
    location: filePath ? `${filePath}${lineText ? `:${lineText}` : ''}` : 'not recorded',
  };
}

const PDF_SEVERITY = {
  ...DOJO_SEVERITY,
  information: 'INFO',
  note: 'INFO',
  moderate: 'MEDIUM',
  warning: 'MEDIUM',
  blocker: 'CRITICAL',
  major: 'MEDIUM',
  minor: 'LOW',
};
const pdfMetadata = (value, limit) =>
  redactText(stripTags(value)).replace(/[\n;]/g, ' ').slice(0, limit);

function genericFromPdf({ target, scanDate, findings }) {
  return {
    target: pdfMetadata(target, 200),
    host: '',
    scanDate: dateOf(scanDate),
    findings: findings.map(raw => {
      const page = `PDF page ${raw.page}`;
      const scannerSeverity = pdfMetadata(raw.severity, 40);
      const severityKey = norm(scannerSeverity.split('(')[0]);
      const [, file, embeddedLine] = /^(.*?):(\d{1,9})$/.exec(raw.file || '') || [];
      const id = pdfMetadata(raw.id, 120) || `PDF-${raw.page}-${raw.row}`;
      const finding = codeFinding({
        originalId: id,
        rule: raw.id ? id : raw.title,
        title: raw.title,
        scannerSeverity,
        severity: Object.hasOwn(PDF_SEVERITY, severityKey) ? PDF_SEVERITY[severityKey] : 'INFO',
        cwe: /^(?:CWE[ -]?)?(\d{1,5})\b/i.exec(raw.cwe || '')?.[1],
        file: pdfMetadata(file || raw.file, 600),
        line: raw.line || embeddedLine,
      });
      finding.description = clip(
        redactEvidenceText(
          [
            `Source: ${page}`,
            raw.description,
            raw.impact && `Impact:\n${raw.impact}`,
            raw.evidence && `Evidence:\n${raw.evidence}`,
          ]
            .filter(Boolean)
            .join('\n\n'),
        ),
        3000,
      );
      finding.remediation = clip(redactEvidenceText(raw.remediation), 3000);
      if (!finding.files.length) finding.location = pdfMetadata(raw.location, 600) || page;
      return finding;
    }),
  };
}

function parseDojo(document) {
  const rows = dojoList(document) || [];
  const findings = rows
    .filter(item => item && typeof item === 'object' && Number.isInteger(item.id))
    .map(item =>
      codeFinding({
        originalId: `DOJO-${item.id}`,
        scanner: item.scanner || item.test?.test_type_name || 'unknown (DefectDojo import)',
        rule:
          item.vuln_id_from_tool ||
          (Array.isArray(item.vulnerability_ids) && item.vulnerability_ids[0]?.vulnerability_id) ||
          (item.cwe ? `CWE-${item.cwe}` : item.title),
        title: item.title,
        severity: DOJO_SEVERITY[norm(item.severity)] || 'INFO',
        scannerSeverity: item.severity,
        description: item.description,
        remediation: item.mitigation,
        cwe: item.cwe ? String(item.cwe) : '',
        file: item.file_path || item.sast_source_file_path,
        line: item.line || item.sast_source_line,
        classification: {
          component: [item.component_name, item.component_version].filter(Boolean).join(' '),
          active: item.active,
          verified: item.verified,
          false_p: item.false_p,
          test: item.test,
        },
      }),
    );
  const products = [
    ...new Set(
      rows.map(item => item?.product_name || item?.test?.engagement?.product?.name).filter(Boolean),
    ),
  ];
  const target =
    products.length === 1
      ? String(products[0]).slice(0, 200)
      : `${findings.length} DefectDojo finding${findings.length === 1 ? '' : 's'}`;
  const dates = rows
    .map(item => dateOf(item?.date))
    .filter(Boolean)
    .sort();
  return { target, host: '', scanDate: dates.at(-1) || '', findings };
}

function parseSonar(document) {
  const { issues, hotspots } = sonarLists(document) || { issues: [], hotspots: [] };
  const paths = new Map(
    (Array.isArray(document.components) ? document.components : [])
      .filter(item => item?.key)
      .map(item => [String(item.key), String(item.path || '')]),
  );
  const pathOf = component =>
    component && typeof component === 'object'
      ? String(component.path || '')
      : paths.get(String(component || '')) ||
        String(component || '')
          .split(':')
          .slice(1)
          .join(':');
  const projects = new Set();
  const findings = [];
  for (const issue of issues) {
    if (!issue || typeof issue.key !== 'string' || !/^[A-Za-z0-9_-]{6,64}$/.test(issue.key))
      continue;
    projects.add(String(issue.project || String(issue.component || '').split(':')[0]));
    const severity =
      issue.severity || (Array.isArray(issue.impacts) ? issue.impacts[0]?.severity : '');
    findings.push(
      codeFinding({
        originalId: `SONAR-${issue.key}`,
        scanner: 'sonarqube',
        rule: issue.rule,
        title: issue.message,
        severity: SONAR_SEVERITY[norm(severity)] || 'INFO',
        scannerSeverity: [severity, issue.type].filter(Boolean).join(' '),
        description: issue.message,
        file: pathOf(issue.component),
        line: issue.line || issue.textRange?.startLine,
        classification: {
          type: issue.type,
          status: issue.status,
          branch: issue.branch,
          tags: Array.isArray(issue.tags) ? issue.tags.join(', ') : '',
        },
      }),
    );
  }
  for (const hotspot of hotspots) {
    if (!hotspot || typeof hotspot.key !== 'string' || !/^[A-Za-z0-9_-]{6,64}$/.test(hotspot.key))
      continue;
    projects.add(
      String(
        hotspot.project?.key ||
          hotspot.project ||
          String(hotspot.component?.key || hotspot.component || '').split(':')[0],
      ),
    );
    const rule =
      typeof hotspot.rule === 'object' && hotspot.rule
        ? hotspot.rule.key
        : hotspot.ruleKey || hotspot.rule;
    findings.push(
      codeFinding({
        originalId: `SONAR-HOTSPOT-${hotspot.key}`,
        scanner: 'sonarqube',
        rule: rule || hotspot.securityCategory,
        title: hotspot.message,
        severity: SONAR_SEVERITY[norm(hotspot.vulnerabilityProbability)] || 'MEDIUM',
        scannerSeverity: `${hotspot.vulnerabilityProbability || 'not stated'} probability security hotspot`,
        description: hotspot.message,
        file: pathOf(hotspot.component),
        line: hotspot.line || hotspot.textRange?.startLine,
        classification: {
          securityCategory: hotspot.securityCategory,
          status: hotspot.status,
          branch: hotspot.branch,
        },
      }),
    );
  }
  const named = [...projects].filter(Boolean);
  return {
    target:
      named.length === 1
        ? named[0].slice(0, 200)
        : `${findings.length} SonarQube finding${findings.length === 1 ? '' : 's'}`,
    host: '',
    scanDate: '',
    findings,
  };
}

function parseTickets(document) {
  return {
    target: redactText(document.target || 'Tracker tickets'),
    host: '',
    scanDate: '',
    findings: document.threatlintFindings.map(item => ({
      ...codeFinding({
        originalId: item.id,
        rule: item.rule,
        title: item.title,
        severity: SEVERITIES.includes(item.severity) ? item.severity : 'MEDIUM',
        scannerSeverity: item.severity,
        description: item.description,
        file: item.file,
        line: item.line,
      }),
      scanner: item.scanner || 'unknown',
      tracker: document.tracker,
    })),
  };
}
function parseSemgrep(document) {
  return {
    target: document.paths?.scanned?.[0] || 'Semgrep scan',
    host: '',
    scanDate: '',
    findings: document.results.map((item, index) => ({
      ...codeFinding({
        originalId: item.extra?.fingerprint || `SEMGREP-${index + 1}`,
        rule: item.check_id,
        title: item.extra?.message,
        description: item.extra?.message,
        severity:
          { ERROR: 'HIGH', WARNING: 'MEDIUM', INFO: 'LOW' }[item.extra?.severity] || 'MEDIUM',
        scannerSeverity: item.extra?.severity,
        cwe: item.extra?.metadata?.cwe?.[0],
        file: item.path,
        line: item.start?.line,
      }),
      scanner: 'semgrep',
      tuning: { scanner: 'semgrep', rule: item.check_id, path: item.path, line: item.start?.line },
    })),
  };
}
function parseTrivy(document) {
  const findings = [];
  for (const result of document.Results)
    for (const [list, kind] of [
      ['Vulnerabilities', 'vulnerabilities'],
      ['Misconfigurations', 'misconfigurations'],
      ['Secrets', 'secrets'],
      ['Licenses', 'licenses'],
    ]) {
      for (const item of result[list] || []) {
        const rule = item.VulnerabilityID || item.ID || item.RuleID || item.Name;
        const file = result.Target;
        const line = item.StartLine || item.CauseMetadata?.StartLine;
        findings.push({
          ...codeFinding({
            originalId: `${rule}; ${file}; ${item.PkgName || line || ''}`,
            rule,
            title: item.Title || `${rule}: ${item.PkgName || file}`,
            severity: SEVERITIES.includes(item.Severity) ? item.Severity : 'MEDIUM',
            scannerSeverity: item.Severity,
            description: item.Description || item.Message || item.Title,
            remediation: item.FixedVersion
              ? `Upgrade ${item.PkgName} to ${item.FixedVersion}`
              : item.Resolution,
            file,
            line,
          }),
          scanner: 'trivy',
          tuning: {
            scanner: 'trivy',
            kind,
            rule,
            path: file,
            ...(item.PkgIdentifier?.PURL ? { purl: item.PkgIdentifier.PURL } : {}),
          },
        });
      }
    }
  return {
    target: document.ArtifactName || 'Trivy scan',
    host: '',
    scanDate: dateOf(document.CreatedAt),
    findings,
  };
}
/** CodeSonar and Datadog SAIST publish SARIF; their driver name says which, so each keeps its own label and tuning path. */
function sarifSource(document) {
  const names = document.runs
    .map(
      run =>
        String(run?.tool?.driver?.name || '') + ' ' + String(run?.tool?.driver?.organization || ''),
    )
    .join(' ')
    .toLowerCase();
  if (/codesonar|grammatech|codesecure/.test(names)) return 'codesonar';
  if (/saist|datadog/.test(names)) return 'datadog-saist';
  if (/owasp abap|abap code scanner/.test(names)) return 'owasp-abap';
  return 'sarif';
}
const SARIF_LEVEL = { error: 'HIGH', warning: 'MEDIUM', note: 'LOW', none: 'INFO' };
/** GitHub-style security-severity (0-10) wins over level, which most SAST tools set to "warning" for everything. */
function sarifSeverity(item, rule) {
  const score = Number(
    item.properties?.['security-severity'] ?? rule?.properties?.['security-severity'],
  );
  if (Number.isFinite(score) && score > 0)
    return score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : 'LOW';
  return SARIF_LEVEL[item.level || rule?.defaultConfiguration?.level] || 'MEDIUM';
}
const sarifCwe = (...tagLists) =>
  tagLists
    .flat()
    .map(tag => String(tag || '').match(/CWE[-: /]*(\d{1,5})/i)?.[1])
    .find(Boolean);
/** A short, untrusted scanner opinion (AI validation, rank, confidence) kept as classification, never as a verdict. */
function sarifSignals(item, rule, source) {
  const props = { ...(rule?.properties || {}), ...(item.properties || {}) };
  const pick = names =>
    names.map(name => props[name]).find(value => value != null && typeof value !== 'object');
  const signals = {
    precision: pick(['precision']),
    confidence: pick(['confidence', 'aiConfidence', 'ai_confidence']),
    scannerVerdict: pick([
      'verdict',
      'aiVerdict',
      'ai_verdict',
      'validation',
      'validationResult',
      'validation_result',
      'is_true_positive',
      'isTruePositive',
    ]),
    kind: item.kind,
    baseline: item.baselineState,
    suppressed: item.suppressions?.length ? 'suppressed in source tool' : undefined,
  };
  if (source === 'codesonar')
    Object.assign(signals, {
      rank: pick(['rank', 'score', 'warningRank']),
      warningClass: pick(['warningClass', 'class', 'category']),
      significance: pick(['significance']),
      priority: pick(['priority']),
      state: pick(['state', 'warningState']),
    });
  return signals;
}
function parseSarif(document, source = sarifSource(document)) {
  const findings = [];
  for (const run of document.runs) {
    const driver = run.tool?.driver || {};
    const rules = new Map(
      [...(driver.rules || []), ...(run.tool?.extensions || []).flatMap(ext => ext.rules || [])]
        .filter(rule => rule?.id)
        .map(rule => [rule.id, rule]),
    );
    for (const item of run.results || []) {
      // A result the producer suppressed (accepted, or no status given) is not a finding to review, as in code scanning.
      if ((item.suppressions || []).some(entry => !entry?.status || entry.status === 'accepted'))
        continue;
      const loc = item.locations?.[0]?.physicalLocation;
      const rule =
        rules.get(item.ruleId) ||
        (Number.isInteger(item.ruleIndex) ? driver.rules?.[item.ruleIndex] : undefined);
      const ruleId = item.ruleId || rule?.id;
      const scanner = source === 'sarif' ? String(driver.name || 'unknown').toLowerCase() : source;
      const fingerprint = Object.values(item.partialFingerprints || item.fingerprints || {}).find(
        value => typeof value === 'string',
      );
      const flow = (item.codeFlows?.[0]?.threadFlows?.[0]?.locations || [])
        .map(step => step.location?.physicalLocation)
        .filter(Boolean)
        .slice(0, 12)
        .map(step => `${step.artifactLocation?.uri || '?'}:${step.region?.startLine || '?'}`)
        .join(' → ');
      const description = [
        item.message?.text,
        rule?.fullDescription?.text && rule.fullDescription.text !== item.message?.text
          ? rule.fullDescription.text
          : '',
        flow ? `Data flow reported by the scanner: ${flow}` : '',
      ]
        .filter(Boolean)
        .join('\n\n');
      findings.push({
        ...codeFinding({
          originalId: fingerprint
            ? `${ruleId}-${fingerprint}`.slice(0, 160)
            : `${ruleId}-${findings.length + 1}`,
          rule: ruleId,
          title:
            rule?.shortDescription?.text && source !== 'sarif'
              ? `${rule.shortDescription.text}: ${item.message?.text || ''}`
              : item.message?.text,
          severity: sarifSeverity(item, rule),
          scannerSeverity:
            item.properties?.['security-severity'] ??
            item.level ??
            rule?.defaultConfiguration?.level,
          cwe: sarifCwe(
            rule?.properties?.tags || [],
            item.properties?.tags || [],
            rule?.relationships?.map(r => r.target?.id) || [],
          ),
          description,
          remediation: rule?.help?.text,
          file: loc?.artifactLocation?.uri,
          line: loc?.region?.startLine,
          classification: source === 'sarif' ? {} : sarifSignals(item, rule, source),
        }),
        scanner,
        ...(source === 'sarif'
          ? {}
          : {
              tuning: {
                scanner: source,
                rule: ruleId,
                path: loc?.artifactLocation?.uri,
                line: loc?.region?.startLine,
              },
            }),
      });
    }
  }
  const target = sourceEntry(source)?.sarifTarget || 'SARIF results';
  return {
    target,
    host: '',
    scanDate: dateOf(document.runs[0]?.invocations?.[0]?.endTimeUtc || ''),
    findings,
  };
}

const ABAP_SEVERITY = {
  Critical: 'CRITICAL',
  High: 'HIGH',
  Medium: 'MEDIUM',
  Low: 'LOW',
  Info: 'INFO',
};
/** The ABAP scanner's Message is the matched source line: literals from secret checks are removed before anything else sees it. */
function parseAbapXlsx(rows) {
  const findings = [];
  for (const row of rows.slice(1)) {
    const [severity, title, file, line, message] = [...row, '', '', '', '', '']
      .slice(0, 5)
      .map(value => String(value).trim());
    if (!title && !file) continue;
    const check = abapChecks.checkForTitle(title);
    const meta = abapChecks.CHECKS[check];
    let snippet = message.replace(/\s+/g, ' ').slice(0, 500);
    if (abapChecks.SECRET_CHECKS.has(check))
      snippet = snippet
        .replace(/'[^']*'|`[^`]*`|"[^"]*"/g, "'[REDACTED]'")
        .replace(/\b\d{3}-?\d{2}-?\d{4}\b/g, '[REDACTED]');
    const path = file.replaceAll('\\', '/');
    const lineNumber = /^\d+(?:\.0)?$/.test(line) ? Math.trunc(Number(line)) : undefined;
    findings.push({
      ...codeFinding({
        originalId: `${check}; ${path}:${lineNumber || ''}`,
        rule: check,
        title,
        severity: ABAP_SEVERITY[severity] || ABAP_SEVERITY[meta?.[1]] || 'MEDIUM',
        scannerSeverity: severity,
        cwe: meta?.[3] ? `CWE-${meta[3]}` : undefined,
        description: `${title}${meta ? ` (${meta[2]})` : ''}. Matched line: ${snippet || 'not recorded'}`,
        file: path,
        line: lineNumber,
        classification: { check, vulnerabilityType: meta?.[2] },
      }),
      scanner: 'owasp-abap',
      tuning: {
        scanner: 'owasp-abap',
        rule: check,
        path,
        line: lineNumber,
        fingerprint: crypto
          .createHash('sha256')
          .update(`${check}\0${message.replace(/\s+/g, ' ').trim().toLowerCase()}`)
          .digest('hex')
          .slice(0, 32),
      },
    });
  }
  return { target: 'OWASP ABAP Code Scanner report', host: '', scanDate: '', findings };
}

/** Report parser for each supported source:format. */
const PARSERS = {
  'invicti:xml': parseInvictiXml,
  'invicti:json': parseInvictiJson,
  'invicti:pdf': invictiFromPdf,
  'mobsf:json': parseMobsf,
  'mobsf:pdf': mobsfFromPdf,
  'tickets:json': parseTickets,
  'semgrep:json': parseSemgrep,
  'trivy:json': parseTrivy,
  'sarif:json': parseSarif,
  'codesonar:json': document => parseSarif(document, 'codesonar'),
  'datadog-saist:json': document => parseSarif(document, 'datadog-saist'),
  'owasp-abap:json': document => parseSarif(document, 'owasp-abap'),
  'owasp-abap:xlsx': parseAbapXlsx,
  'defectdojo:json': parseDojo,
  'sonarqube:json': parseSonar,
  'generic:pdf': genericFromPdf,
};

/** Full parse of a detected report into redacted findings with stable FP-NNN ids (highest severity first). Every finding
 *  is reviewed: there is no count limit, and the model sees them in batches of BATCH_SIZE. */
function extract(detected) {
  const parse = PARSERS[`${detected.source}:${detected.format}`];
  if (!parse)
    fail(
      `${sourceEntry(detected.source)?.label || detected.source} ${detected.format} reports are not supported`,
    );
  const parsed = parse(detected.document);
  const ordered = parsed.findings
    .map((finding, index) => ({ ...finding, order: index }))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.order - b.order);
  const kept = ordered.map((finding, index) => {
    const { order, ...rest } = finding;
    return {
      ...rest,
      id: `FP-${String(index + 1).padStart(3, '0')}`,
      originalId: rest.originalId || `${detected.source}-${order + 1}`,
    };
  });
  return {
    ...parsed,
    source: detected.source,
    format: detected.format,
    findings: kept,
    total: parsed.findings.length,
    omitted: 0,
  };
}

async function parseScanReport(buffer, { source = 'auto' } = {}) {
  return extract(await readReport(buffer, source));
}

// ── Jobs ─────────────────────────────────────────────────────────────────────

const PROVIDER_FIELDS = [
  'provider',
  'model',
  'apiKey',
  'bedrockApiKey',
  'bedrockRegion',
  'openaiApiKey',
  'copilotToken',
  'lmstudioUrl',
  'lmstudioModel',
];

/**
 * Upload jobs. options.override replaces model calls (tests); integrations.fetchImpl is the ServiceNow transport.
 * Job summaries (never the upload or provider credentials) persist in <store>/scan-imports.json.
 */
function createScanImports({ store, reports, override, integrations = {} }) {
  const index = store.directory ? path.join(store.directory, 'scan-imports.json') : null;
  const jobs = new Map();
  const listeners = new Set();
  const admitImport = createLimiter(BATCH_CONCURRENCY, 32);
  const pending = new Map();
  let closed = false;
  if (index && fs.existsSync(index)) {
    try {
      for (const job of JSON.parse(fs.readFileSync(index, 'utf8'))) {
        if (!job?.id) continue;
        if (!['done', 'error'].includes(job.status))
          Object.assign(job, {
            status: 'error',
            error:
              'Interrupted: the Workbench restarted before this import finished; upload it again.',
          });
        jobs.set(job.id, job);
      }
    } catch {
      /* an unreadable index starts empty; reports themselves are unaffected */
    }
  }

  function persist() {
    if (!index) return;
    writeFileAtomic(index, JSON.stringify([...jobs.values()].slice(-MAX_JOBS), null, 2), {
      ifModeRefused: 'continue',
    });
  }

  function summary(job, withFindings = true) {
    const located = job.reportId ? reports.find(job.reportId) : null;
    const { findings, ...rest } = job;
    return {
      ...rest,
      reportId: located ? job.reportId : null,
      reportUnavailable: Boolean(job.reportId && !located),
      report: located ? reports.metadata(located.report) : null,
      ...(withFindings ? { findings } : {}),
    };
  }

  function update(job, changes) {
    Object.assign(job, changes, { updatedAt: Date.now() });
    persist();
    const event = {
      type: 'scan_import_update',
      id: job.id,
      status: job.status,
      detail: job.detail || '',
      scanImport: summary(job, false),
    };
    for (const listener of listeners) {
      try {
        listener(event);
      } catch {
        /* a closed socket must not stop the job */
      }
    }
  }

  function importSession() {
    const existing = [...store.sessions.values()].find(
      session => session.provenance?.kind === 'scan-import' && fs.existsSync(session.repoPath),
    );
    if (existing) return existing.id;
    const directory = store.directory
      ? path.join(store.directory, 'scan-imports')
      : fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-scan-imports-'));
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const id = store.create(directory);
    store.sessions.get(id).provenance = { kind: 'scan-import', repository: 'Scan imports' };
    store.save();
    return id;
  }

  function resolveSettings(fields) {
    if (!PROVIDER_FIELDS.some(name => fields[name]))
      return { settings: null, warning: NOT_TRIAGED };
    try {
      return { settings: providerRequest(fields), warning: null };
    } catch (error) {
      return { settings: null, warning: `not triaged: ${redact(error.message)}` };
    }
  }

  async function runJob(job, detected, settings, workspace, supportingEvidence, signal) {
    const uploadedAt = new Date(job.createdAt);
    try {
      checkAbort(signal);
      update(job, { status: 'parsing', detail: 'Extracting and redacting findings' });
      const parsed = extract(detected);
      update(job, {
        target: parsed.target,
        title: reportTitle(parsed, null, uploadedAt),
        counts: { total: parsed.findings.length, tp: 0, fp: 0, unverified: 0 },
        findings: parsed.findings.map(finding => ({
          id: finding.id,
          originalId: finding.originalId,
          title: finding.title,
          severity: finding.severity,
          disposition: null,
          confidence: null,
          location: finding.location,
        })),
      });
      const execution = batchExecution(
        job.execution,
        settings ? Math.ceil(parsed.findings.length / BATCH_SIZE) : 0,
      );
      update(job, {
        execution,
        status: 'triaging',
        detail: settings
          ? `Triaging with ${settings.model}`
          : 'Saving findings without model review',
      });
      const verdicts = await triage(parsed, {
        settings,
        override,
        workspace,
        signal,
        execution,
        emptyRepo: workspace ? null : store.sessions.get(importSession())?.repoPath,
        filename: job.filename,
        supportingEvidence,
        warning: job.warning,
        onProgress: detail => update(job, { detail }),
      });
      checkAbort(signal);
      const tally = counts(parsed.findings, verdicts);
      const unreviewed = [...verdicts.values()].filter(verdict => !verdict.triaged);
      const reviewedCount = tally.total - unreviewed.length;
      const warning = unreviewed.length
        ? job.warning ||
          `${unreviewed.length} finding(s) received no usable verdict. ${unreviewed[0].rationale}`
        : null;
      const title = reportTitle(parsed, tally, uploadedAt);
      const markdown = reportMarkdown(parsed, verdicts, {
        filename: job.filename,
        workspace,
        model: settings ? `${settings.provider} ${settings.model}` : null,
        warning,
        uploadedAt,
      });
      const sessionId = workspace?.id || importSession();
      const report = await reports.save(AGENT_ID, markdown, sessionId, {
        title,
        source: {
          kind: 'scan-import',
          scanner: entryFor(parsed.source).label,
          importId: job.id,
          execution: job.execution,
        },
      });
      update(job, {
        status: 'done',
        detail: report.pdfPath
          ? 'Report saved (Markdown and PDF)'
          : 'Report saved (Markdown only; PDF export unavailable)',
        title,
        counts: tally,
        reviewedCount,
        warning,
        reportId: report.id,
        sessionId,
        findings: parsed.findings.map(finding => {
          const verdict = verdicts.get(finding.id);
          return {
            id: finding.id,
            originalId: finding.originalId,
            title: finding.title,
            severity: verdict.severity,
            disposition: verdict.disposition,
            unverified: verdict.unverified,
            confidence: verdict.confidence,
            location: finding.location,
          };
        }),
      });
    } catch (error) {
      update(job, { status: 'error', error: redact(error.message), detail: '' });
    }
  }

  /** Validates and structurally parses the upload now (bad input is a 400); extraction and triage run in the background. */
  async function create({ filename, content, fields = {} }) {
    if (closed) fail('The import runner is shutting down', 503);
    let execution;
    try {
      execution = batchExecution(fields.execution);
    } catch (error) {
      fail(error.message);
    }
    const name =
      path
        .basename(String(filename || 'scan-report'))
        .replace(/[^\w.() -]/g, '_')
        .slice(0, 200) || 'scan-report';
    const evidence = fields.supportingEvidence;
    if (
      evidence != null &&
      (typeof evidence !== 'string' || evidence.length > MAX_SUPPORTING_EVIDENCE)
    ) {
      fail(
        `Supporting evidence must be text of at most ${MAX_SUPPORTING_EVIDENCE.toLocaleString('en-US')} characters`,
      );
    }
    const detected = await readReport(content, String(fields.source || 'auto').toLowerCase());
    if (closed) fail('The import runner is shutting down', 503);
    const number =
      fields.number == null || fields.number === ''
        ? null
        : servicenow.parseReviewTicket(fields.number);
    if (number && fields.avit) fail('Supply either a ServiceNow ticket number or an AVIT mapping');
    const avit = parseAvitMapping(
      number && servicenow.AVIT_PATTERN.test(number) ? number : fields.avit,
    );
    let workspace = null;
    if (fields.workspaceId) {
      const session = store.sessions.get(String(fields.workspaceId));
      if (!session || !fs.existsSync(session.repoPath))
        fail('Workspace not found; open the repository in the Workbench first', 404);
      workspace = { id: session.id, repoPath: session.repoPath, provenance: session.provenance };
    }
    if (fields.sourceUrl) {
      require('./source-context.cjs').sourceLink(
        fields.sourceUrl,
        integrations.sourceConnections?.() || [],
      );
      if (workspace)
        fail('Choose either a workspace or a source link, so the reviewed revision is unambiguous');
      if (!integrations.resolveSource) fail('Source checkout is unavailable', 503);
      workspace = await integrations.resolveSource(fields.sourceUrl, fields.sourceBranch || '');
    }
    const { settings, warning } = resolveSettings(fields);
    const supportingEvidence =
      settings && evidence ? clip(redactEvidenceText(evidence), MAX_SUPPORTING_EVIDENCE) : '';
    const id = crypto.randomUUID();
    const job = {
      id,
      execution,
      status: 'queued',
      source: detected.source,
      format: detected.format,
      filename: name,
      title: `${entryFor(detected.source).label} import — ${name}`,
      target: '',
      counts: { total: 0, tp: 0, fp: 0, unverified: 0 },
      findings: [],
      reportId: null,
      sessionId: workspace?.id || null,
      workspaceId: workspace?.id || null,
      avit,
      ...(number && !avit ? { number } : {}),
      model: settings
        ? {
            provider: settings.provider,
            model: settings.model,
            ...(settings.effort ? { effort: settings.effort } : {}),
          }
        : null,
      warning,
      detail: 'Queued',
      servicenow: null,
      scanners: {},
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
    jobs.set(id, job);
    while (jobs.size > MAX_JOBS) jobs.delete(jobs.keys().next().value);
    persist();
    // The caller's answer describes the job as accepted; the background run starts mutating `job` immediately.
    const accepted = { id: job.id, status: job.status };
    // Independent uploads may overlap. Supporting evidence and session keys remain only in this closure; admission is bounded.
    const controller = new AbortController();
    const done = admitImport(
      () => runJob(job, detected, settings, workspace, supportingEvidence, controller.signal),
      { signal: controller.signal },
    )
      .catch(error => update(job, { status: 'error', error: redact(error.message), detail: '' }))
      .finally(() => pending.delete(id));
    pending.set(id, { controller, done });
    return { job, accepted, done };
  }

  function jobFor(id) {
    return jobs.get(id) || fail('Scan import not found', 404);
  }

  /** Attach the report after confirmation. AVITs retain the reviewed verdict workflow. */
  async function post(id, body = {}) {
    const job = jobFor(id);
    if (body.confirm !== true)
      fail(
        'Posting to ServiceNow needs confirmation: send {"confirm": true} after the user confirms',
      );
    if (job.status !== 'done') fail(`The import is ${job.status}; post once triage is done`, 409);
    if (body.number && body.avit)
      fail('Supply either a ServiceNow ticket number or an AVIT mapping');
    const explicitAvit = body.avit != null && body.avit !== '';
    const number =
      body.number == null || body.number === ''
        ? explicitAvit
          ? null
          : job.number
        : servicenow.parseReviewTicket(body.number);
    const attachmentOnly = number && !servicenow.AVIT_PATTERN.test(number);
    const mapping = explicitAvit
      ? parseAvitMapping(body.avit)
      : number && !attachmentOnly
        ? number
        : job.avit;
    if (!attachmentOnly && !mapping)
      fail(
        'Posting to ServiceNow is disabled: enter an AVIT, ISST, or SCTASK number (or finding-id=AVIT pairs) to post.',
      );
    const located = job.reportId && reports.find(job.reportId);
    if (!located) fail('The triage report is no longer available', 404);
    const { report } = located;
    const attachmentNumber = attachmentOnly
      ? number
      : !job.findings.length && typeof mapping === 'string'
        ? mapping
        : null;
    const document = reportDocument(report);
    if (!attachmentNumber && !document) fail(DOCUMENT_UNAVAILABLE, 409);
    const credentials = servicenow.validateCredentials(body.servicenow);
    if (attachmentNumber) {
      const action = await servicenow.attachReview(credentials, attachmentNumber, report, {
        fetchImpl: integrations.fetchImpl,
      });
      update(job, {
        number: attachmentNumber,
        servicenow: { postedAt: Date.now(), ok: true, actions: [action] },
      });
      return { ok: true, actions: [action] };
    }
    const targets = avitTargets(mapping, job.findings);
    const content = fs.readFileSync(document.path);
    const actions = [];
    for (const target of targets) {
      const name = `${target.avit}-threatlint-fp-review.${document.ext}`;
      try {
        const files = [
          { name, content, type: document.type },
          await onePager.attachment(report.mdPath, name, {
            avit: target.avit,
            findingId: target.findings[0],
          }),
        ];
        const result = await servicenow.resolveAvit(
          credentials,
          target.avit,
          { disposition: target.disposition, unverified: target.unverified, files },
          {
            fetchImpl: integrations.fetchImpl,
            reviewSemgrep: avit =>
              reviewSemgrepAvit(avit, { job, body, credentials, integrations }),
          },
        );
        const attached = result.attachments
          .map(item => `${item.name}${item.alreadyAttached ? ' (already attached)' : ''}`)
          .join(', ');
        const detail =
          result.detail ||
          (result.action === 'closed'
            ? `Attached ${attached}; closed as false positive${result.substateNote ? ` (${result.substateNote})` : ''}`
            : result.action === 'noted'
              ? `Attached ${attached}; ${target.disposition} work note added; left open`
              : `Attached ${attached}; ServiceNow kept state ${result.state ?? 'unknown'} / ${result.substate ?? 'unknown'} (pending approval?)`);
        actions.push({ ...result, number: target.avit, detail, findings: target.findings });
      } catch (error) {
        // One AVIT: its error is the response. Several: each outcome is reported, so a partial post is never hidden.
        if (targets.length === 1) throw error;
        actions.push({
          avit: target.avit,
          number: target.avit,
          action: error.code === 'avit_review_blocked' ? 'blocked' : 'error',
          disposition: target.disposition,
          findings: target.findings,
          detail: error.message,
          error: error.message,
          ...(error.code ? { code: error.code } : {}),
        });
      }
    }
    const ok = actions.every(
      action => !action.error && (action.disposition !== 'FALSE POSITIVE' || action.closed),
    );
    update(job, {
      avit: mapping,
      number: null,
      servicenow: {
        postedAt: Date.now(),
        ok,
        actions: actions.map(({ sysId, ...action }) => action),
      },
    });
    return { ok, actions };
  }

  /**
   * The explicit, confirmed post to DefectDojo or SonarQube. Findings imported from that tool map to themselves; others
   * need a reference for the whole upload or finding-id=reference pairs. DefectDojo gets the PDF report attached;
   * SonarQube (no attachments) gets a summary comment naming where the report lives.
   */
  async function postScanner(id, body = {}) {
    const job = jobFor(id);
    const spec = scanners.tool(body.tool);
    if (body.confirm !== true)
      fail(
        `Posting to ${spec.label} needs confirmation: send {"confirm": true} after the user confirms`,
      );
    if (job.status !== 'done') fail(`The import is ${job.status}; post once triage is done`, 409);
    let mapping =
      body.references != null && body.references !== ''
        ? parseReferenceMapping(spec.id, body.references)
        : null;
    // job.source comes from the persisted index: an unknown, old or prototype-key source has no write-back tool.
    if (!mapping && sourceEntry(job.source)?.writeBack === spec.id)
      mapping = Object.fromEntries(job.findings.map(finding => [finding.id, finding.originalId]));
    if (!mapping)
      fail(
        `Posting to ${spec.label} is disabled: this upload did not come from ${spec.label}. Enter the ${spec.label} reference (or finding-id=reference pairs) to post.`,
      );
    const located = job.reportId && reports.find(job.reportId);
    if (!located) fail('The triage report is no longer available', 404);
    const { report } = located;
    const document = reportDocument(report);
    if (spec.attachments && !document) fail(DOCUMENT_UNAVAILABLE, 409);
    let where = '';
    if (spec.id === 'sonar') {
      if (body.reportUrl) {
        let url;
        try {
          url = new URL(String(body.reportUrl));
        } catch {
          fail('The report location must be an https:// URL');
        }
        if (url.protocol !== 'https:' || url.username || url.password)
          fail('The report location must be an https:// URL');
        where = url.href;
      } else
        where = `Threatlint Workbench report "${String(job.title).slice(0, 200)}" (Findings; PDF ${document ? path.basename(document.path) : 'unavailable'})`;
    }
    const targets = groupTargets(mapping, job.findings);
    const connection = scanners.connection(spec.id);
    const content = spec.attachments ? fs.readFileSync(document.path) : null;
    const actions = [];
    for (const target of targets) {
      try {
        const result =
          spec.id === 'dojo'
            ? await scanners.resolveDojo(
                connection,
                target.reference,
                {
                  disposition: target.disposition,
                  unverified: target.unverified,
                  files: [
                    {
                      name: `${target.reference}-threatlint-fp-review.${document.ext}`,
                      content,
                      type: document.type,
                    },
                    await onePager.attachment(
                      report.mdPath,
                      `${target.reference}-threatlint-fp-review.${document.ext}`,
                      { findingId: target.findings[0] },
                    ),
                  ],
                },
                { fetchImpl: integrations.fetchImpl },
              )
            : await scanners.resolveSonar(
                connection,
                target.reference,
                {
                  disposition: target.disposition,
                  unverified: target.unverified,
                  summary: `${target.findings.join(', ')} ${target.disposition} in ${String(job.title).slice(0, 200)}`,
                  where,
                },
                { fetchImpl: integrations.fetchImpl },
              );
        const attached = result.attachments
          .map(item => `${item.name}${item.alreadyAttached ? ' (already attached)' : ''}`)
          .join(', ');
        const detail =
          {
            closed:
              spec.id === 'dojo'
                ? 'marked false positive (inactive)'
                : 'marked false positive / safe',
            'close not applied': 'false positive not applied',
            verified: 'marked verified; left active',
            confirmed: 'confirmed; left open',
            noted: `${target.disposition} ${spec.id === 'dojo' ? 'note' : 'comment'} added; left open`,
            'verify not applied': 'verified not applied',
          }[result.action] || result.action;
        actions.push({
          ...result,
          number: target.reference,
          findings: target.findings,
          detail: `${attached ? `Attached ${attached}; ` : ''}${detail}${result.detail ? ` (${result.detail})` : ''}`,
        });
      } catch (error) {
        if (targets.length === 1) throw error;
        actions.push({
          reference: target.reference,
          number: target.reference,
          action: 'error',
          disposition: target.disposition,
          findings: target.findings,
          detail: error.message,
          error: error.message,
          ...(error.code ? { code: error.code } : {}),
        });
      }
    }
    const ok = actions.every(
      action => !action.error && (action.disposition !== 'FALSE POSITIVE' || action.closed),
    );
    update(job, {
      scanners: {
        ...(job.scanners || {}),
        [spec.id]: {
          postedAt: Date.now(),
          ok,
          actions: actions.map(({ note, ...action }) => action),
        },
      },
    });
    return { ok, tool: spec.id, actions };
  }

  const idle = async () => {
    while (pending.size) await Promise.all([...pending.values()].map(item => item.done));
  };
  const close = async () => {
    closed = true;
    for (const item of pending.values()) item.controller.abort();
    await idle();
  };
  return {
    create,
    post,
    postScanner,
    get: id => summary(jobFor(id)),
    list: () =>
      [...jobs.values()].sort((a, b) => b.createdAt - a.createdAt).map(job => summary(job, false)),
    subscribe: listener => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    idle,
    close,
    get active() {
      return pending.size > 0;
    },
  };
}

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
