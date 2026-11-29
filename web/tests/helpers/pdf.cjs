'use strict';

const fs = require('node:fs');

/** Stands in for md_to_pdf.py in tests: writes a minimal PDF-signed file. */
async function convertToPdf(_mdPath, pdfPath) {
  fs.writeFileSync(pdfPath, '%PDF-test');
}

module.exports = { convertToPdf };
