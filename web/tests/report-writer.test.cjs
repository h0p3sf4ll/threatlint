'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createStore } = require('../lib/store.cjs');
const { createReportWriter } = require('../lib/report-writer.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');

function fixture(t, converter) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-writer-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const store = createStore(directory);
  return {
    writer: createReportWriter(store, { convertToPdf: converter }),
    sessionId: store.create(directory),
    store,
  };
}

describe('Report conversion boundary', () => {
  const markdown = '# Review — synthetic fixture\nNo material findings.\n';

  it('reserves unique paths before concurrent same-agent conversions yield', async t => {
    const gates = [];
    const { writer, sessionId } = fixture(
      t,
      (mdPath, pdfPath) =>
        new Promise(resolve => {
          gates.push(() => {
            fs.writeFileSync(pdfPath, fs.readFileSync(mdPath));
            resolve();
          });
        }),
    );
    t.mock.method(Date, 'now', () => 123456789);
    const first = writer.save(
      'appsec-findings-reviewer',
      '# First\nNo material findings.',
      sessionId,
    );
    const second = writer.save(
      'appsec-findings-reviewer',
      '# Second\nNo material findings.',
      sessionId,
    );
    assert.equal(gates.length, 2);
    gates[1]();
    gates[0]();
    const [a, b] = await Promise.all([first, second]);
    assert.notEqual(a.mdPath, b.mdPath);
    assert.notEqual(a.pdfPath, b.pdfPath);
    assert.match(fs.readFileSync(a.mdPath, 'utf8'), /First/);
    assert.match(fs.readFileSync(b.mdPath, 'utf8'), /Second/);
  });

  it('uses the injected converter without a shell or Python dependency', async t => {
    const calls = [];
    const { writer, sessionId } = fixture(t, async (...args) => {
      calls.push(args);
      await convertToPdf(...args);
    });
    const report = await writer.save('appsec-code-reviewer', markdown, sessionId);
    assert.deepEqual(calls, [[report.mdPath, report.pdfPath]]);
    assert.equal(fs.readFileSync(report.mdPath, 'utf8'), markdown);
    assert.equal(fs.readFileSync(report.pdfPath, 'utf8'), '%PDF-test');
    assert.equal(writer.metadata(report).hasPdf, true);
    assert.equal(report.conversionNote, null);
  });

  it('preserves Markdown and reports unavailable PDF conversion', async t => {
    const { writer, sessionId } = fixture(t, async () => {
      throw new Error('Synthetic conversion failure');
    });
    const report = await writer.save('appsec-code-reviewer', markdown, sessionId);
    assert.equal(fs.readFileSync(report.mdPath, 'utf8'), markdown);
    assert.equal(report.pdfPath, null);
    assert.equal(writer.metadata(report).pdfUrl, null);
    assert.match(report.conversionNote, /PDF report could not be generated/);
  });

  it('does not advertise a PDF the converter failed to create', async t => {
    const { writer, sessionId } = fixture(t, async () => {});
    const report = await writer.save('appsec-code-reviewer', markdown, sessionId);
    assert.equal(report.pdfPath, null);
    assert.equal(writer.metadata(report).hasPdf, false);
    assert.match(report.conversionNote, /PDF report could not be generated/);
  });
});

describe('A history that cannot be saved', () => {
  for (const [name, error, message, kept] of [
    ['is too long: the report is taken out', new RangeError('Invalid string length'), /no room/, 0],
    ['cannot be written now: the report waits for the next save', new Error('EBUSY'), /EBUSY/, 1],
  ])
    it(name, async t => {
      const { writer, sessionId, store } = fixture(t, convertToPdf);
      t.mock.method(store, 'save', undo => {
        if (!kept) undo(); // store.cjs save()
        throw error;
      });
      const markdown = '# Review\nNo material findings.\n';
      await assert.rejects(writer.save('appsec-code-reviewer', markdown, sessionId), message);
      assert.equal(store.sessions.get(sessionId).reports.length, kept);
      const files = fs.readdirSync(path.join(store.directory, 'reports', sessionId));
      assert.equal(files.length, 2 * kept);
    });
});

describe('Saved report deletion', () => {
  const markdown = '# Review\nNo material findings.\n';

  it('leaves a stored path outside the managed report directory alone', async t => {
    const { writer, sessionId, store } = fixture(t, convertToPdf);
    const report = await writer.save('appsec-code-reviewer', markdown, sessionId);
    const unrelated = path.join(store.directory, 'unrelated.docx');
    fs.writeFileSync(unrelated, 'keep this file');
    report.pdfPath = unrelated;

    assert.equal(writer.remove(report), true);
    assert.equal(writer.find(report.id), null);
    assert.equal(fs.existsSync(report.mdPath), false);
    assert.equal(fs.readFileSync(unrelated, 'utf8'), 'keep this file');
  });

  it('removes the files of a report saved under a retired agent id, by their stored names', async t => {
    const { writer, sessionId } = fixture(t, convertToPdf);
    const report = await writer.save('appsec-findings-reviewer', markdown, sessionId);
    // As saved before the rename: the stored id and the file names on disk are the retired ones.
    for (const key of ['mdPath', 'pdfPath']) {
      const legacy = report[key].replace('appsec-findings-reviewer-', 'appsec-fp-reviewer-');
      fs.renameSync(report[key], legacy);
      report[key] = legacy;
    }
    report.agentId = 'appsec-fp-reviewer';

    assert.equal(writer.remove(report), true);
    assert.equal(writer.find(report.id), null);
    assert.equal(fs.existsSync(report.mdPath), false);
    assert.equal(fs.existsSync(report.pdfPath), false);
  });

  it('restores the report and both files if saving the history fails', async t => {
    const { writer, sessionId, store } = fixture(t, convertToPdf);
    const report = await writer.save('appsec-code-reviewer', markdown, sessionId);
    t.mock.method(store, 'save', () => {
      throw new Error('Synthetic history write failure');
    });

    assert.throws(() => writer.remove(report), /Synthetic history write failure/);
    assert.equal(writer.find(report.id).report, report);
    assert.equal(fs.readFileSync(report.mdPath, 'utf8'), markdown);
    assert.equal(fs.readFileSync(report.pdfPath, 'utf8'), '%PDF-test');
  });
});
