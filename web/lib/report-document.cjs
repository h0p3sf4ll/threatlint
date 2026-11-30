'use strict';

/**
 * The shareable document for a saved report: the PDF rendered from its Markdown.
 * Reports saved before PDF export carry a Word file instead; it is still downloaded and attached as-is.
 */
const fs = require('node:fs');

const PDF_TYPE = 'application/pdf';
const DOCX_TYPE = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
const UNAVAILABLE =
  'The PDF report could not be generated; Markdown remains available. Check that Python 3 is installed (or set THREATLINT_PYTHON) and save the review again.';

/** { path, ext, type } for the report's document, or null when it has none on disk. */
function reportDocument(report) {
  for (const [file, ext, type] of [
    [report?.pdfPath, 'pdf', PDF_TYPE],
    [report?.docxPath, 'docx', DOCX_TYPE],
  ]) {
    if (typeof file === 'string' && fs.existsSync(file)) return { path: file, ext, type };
  }
  return null;
}

/** The document, or an HTTP 409 explaining it cannot be attached. */
function requireDocument(report, fail) {
  const document = reportDocument(report);
  if (!document) fail(UNAVAILABLE, 409);
  return document;
}

module.exports = { reportDocument, requireDocument, PDF_TYPE, DOCX_TYPE, UNAVAILABLE };
