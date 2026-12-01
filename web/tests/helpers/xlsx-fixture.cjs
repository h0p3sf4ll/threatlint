'use strict';

/**
 * Builds a small XLSX workbook from rows of strings so XLSX-import tests are self-describing (no binary fixtures and
 * no real scan reports). The first worksheet holds the rows as shared strings; nothing else is in the workbook.
 */
const JSZip = require('jszip');

async function makeXlsx(rows) {
  const zip = new JSZip();
  const ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"';
  const strings = [];
  const esc = value => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;');
  const body = rows
    .map(
      (row, r) =>
        `<row r="${r + 1}">${row
          .map((value, c) => {
            strings.push(esc(value));
            return `<c r="${String.fromCharCode(65 + c)}${r + 1}" t="s"><v>${strings.length - 1}</v></c>`;
          })
          .join('')}</row>`,
    )
    .join('');
  zip.file('[Content_Types].xml', '<Types/>');
  zip.file('xl/workbook.xml', `<workbook ${ns}/>`);
  zip.file(
    'xl/worksheets/sheet1.xml',
    `<worksheet ${ns}><sheetData>${body}</sheetData></worksheet>`,
  );
  zip.file(
    'xl/sharedStrings.xml',
    `<sst ${ns}>${strings.map(text => `<si><r><t>${text}</t></r></si>`).join('')}</sst>`,
  );
  return zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
}

module.exports = { makeXlsx };
