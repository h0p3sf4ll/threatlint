'use strict';

/**
 * Intake of an uploaded scan report: the size limit, detection by content (never by file name) of text,
 * XLSX and PDF uploads in a fixed order, the source hint check, and the full parse into redacted
 * findings with stable FR-NNN ids. PARSERS is the only list of supported source:format pairs.
 * Uploads are untrusted: XML is parsed without DTDs or entities and ZIP archives through the bounded
 * reader.
 */

const { pdfLines } = require('../pdf-text.cjs');
const {
  detectPdf,
  parseInvictiPdf,
  parseMobsfPdf,
  parseGenericPdf,
} = require('../scan-import-pdf.cjs');
const { SCAN_SOURCES, sourceEntry, sourceIds } = require('../scan-sources.cjs');
const { MAX_UPLOAD, MAX_PATH, fail, savedWithin, SEVERITY_RANK } = require('./vocabulary.cjs');
const { parseXml, descendants, localName, child, textOf } = require('../xml.cjs');
const zip = require('../zip.cjs');
const {
  isMobsf,
  invictiList,
  parseInvictiXml,
  parseInvictiJson,
  parseMobsf,
  invictiFromPdf,
  mobsfFromPdf,
} = require('./parse-dast-mobile.cjs');
const {
  dojoList,
  sonarLists,
  genericFromPdf,
  parseDojo,
  parseSonar,
  parseTickets,
  parseSemgrep,
  parseTrivy,
  sarifSource,
  parseSarif,
  parseAbapXlsx,
} = require('./parse-code-findings.cjs');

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
// Characters of all kept cells together: a shared string counts once for every cell that names it.
const MAX_SHEET_TEXT = 64 * 1024 * 1024;
// Rows with text: one with all five cells has 11 XML elements, so a full report reaches the element limit first.
const MAX_SHEET_ROWS = 50_000;
const CONTROL = /[\p{Cc}\p{Cs}]/u; // in JSON each takes six characters
const cellText = node =>
  node
    ? descendants(node, 't')
        .map(item => item.text)
        .join('') || node.text
    : '';
/**
 * First worksheet's rows as strings (shared and inline strings), using the bounded ZIP reader and DTD-refusing XML
 * parser. Only the report's own columns are kept, so a cell reference far to the right pads nothing.
 */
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
  let characters = 0,
    rows = 0;
  return descendants(part(sheet), 'row').map(row => {
    const values = [];
    for (const cell of row.children.filter(item => localName(item.name) === 'c')) {
      const at = column(cell.attrs.r);
      if (Math.max(at, values.length) >= ABAP_HEADERS.length) continue;
      const value = child(cell, 'v');
      const text =
        cell.attrs.t === 's'
          ? (shared[Number(textOf(value) || Number.NaN)] ?? '')
          : cell.attrs.t === 'inlineStr'
            ? cellText(child(cell, 'is'))
            : textOf(value);
      while (values.length < at) values.push('');
      values.push(String(text ?? ''));
      characters += values.at(-1).length;
      if (characters > MAX_SHEET_TEXT) fail('The worksheet holds too much text');
    }
    if (values.some(Boolean) && ++rows > MAX_SHEET_ROWS) fail('The worksheet holds too many rows');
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
  const paths = rows.map(row => (row[2] || '').trim());
  if (paths.some(path => path.length > MAX_PATH || CONTROL.test(path)))
    fail(`A file path in the report has more than ${MAX_PATH} characters or a control character`);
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

/** Report parser for each supported source:format: takes the document and savedWithin(), which every finding passes. */
const PARSERS = {
  'invicti:xml': parseInvictiXml,
  'invicti:json': parseInvictiJson,
  'invicti:pdf': invictiFromPdf,
  'mobsf:json': parseMobsf,
  'mobsf:pdf': mobsfFromPdf,
  'tickets:json': parseTickets,
  'semgrep:json': parseSemgrep,
  'trivy:json': parseTrivy,
  'sarif:json': (document, kept) => parseSarif(document, undefined, kept),
  'codesonar:json': (document, kept) => parseSarif(document, 'codesonar', kept),
  'datadog-saist:json': (document, kept) => parseSarif(document, 'datadog-saist', kept),
  'owasp-abap:json': (document, kept) => parseSarif(document, 'owasp-abap', kept),
  'owasp-abap:xlsx': parseAbapXlsx,
  'defectdojo:json': parseDojo,
  'sonarqube:json': parseSonar,
  'generic:pdf': genericFromPdf,
};

/** Full parse of a detected report into redacted findings with stable FR-NNN ids (highest severity first). Every finding
 *  is reviewed: there is no count limit, only one on what they take when saved, and the model sees them in batches of
 *  BATCH_SIZE. */
function extract(detected, limit) {
  const parse = PARSERS[`${detected.source}:${detected.format}`];
  if (!parse)
    fail(
      `${sourceEntry(detected.source)?.label || detected.source} ${detected.format} reports are not supported`,
    );
  const parsed = parse(detected.document, savedWithin(limit));
  const ordered = parsed.findings
    .map((finding, index) => ({ ...finding, order: index }))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.order - b.order);
  const kept = ordered.map((finding, index) => {
    const { order, ...rest } = finding;
    return {
      ...rest,
      id: `FR-${String(index + 1).padStart(3, '0')}`,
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

module.exports = { decodeUpload, readReport, detect, extract, parseScanReport };
