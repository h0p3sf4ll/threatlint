'use strict';

/**
 * Feature: the pure decisions a scan-import post makes before it contacts a tracker.
 *
 * planServiceNowPost decides, from a finished job and the request body, whether the post is refused,
 * attaches the report to an ISST or SCTASK ticket, or resolves AVITs, and with which mapping.
 * sonarReportLocation decides where a SonarQube comment says the full report lives, and refuses a
 * location that is not a plain https:// URL. Neither reads the network, the disk or the clock.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.THREATLINT_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-home-'));

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  planServiceNowPost,
  sonarReportLocation,
  parseAvitMapping,
} = require('../lib/scan-import/write-back.cjs');

const DONE = { status: 'done', avit: null, findings: [] };
const LOCATION_RULE = 'The report location must be an https:// URL';

/** The status and message planServiceNowPost or sonarReportLocation refuses with. */
function refusal(decide) {
  try {
    decide();
  } catch (error) {
    return { status: error.status, message: error.message };
  }
  return null;
}

describe('Feature: planServiceNowPost decides what a ServiceNow post does', () => {
  it('Scenario: Given an unconfirmed body and an unfinished job, when the post is planned, then confirmation is refused first with 400', () => {
    assert.deepEqual(
      refusal(() => planServiceNowPost({ ...DONE, status: 'triaging' }, { avit: 'AVIT0042599' })),
      {
        status: 400,
        message:
          'Posting to ServiceNow needs confirmation: send {"confirm": true} after the user confirms',
      },
    );
  });

  it('Scenario: Given a confirmed body and a job that is still triaging, when the post is planned, then it is refused with 409', () => {
    assert.deepEqual(
      refusal(() => planServiceNowPost({ ...DONE, status: 'triaging' }, { confirm: true })),
      { status: 409, message: 'The import is triaging; post once triage is done' },
    );
  });

  it('Scenario: Given a confirmed body with both a ticket number and an AVIT mapping and a job that is still triaging, when the post is planned, then the unfinished job is refused first with 409', () => {
    const body = { confirm: true, number: 'ISST0012345', avit: 'AVIT0042599' };
    assert.deepEqual(
      refusal(() => planServiceNowPost({ ...DONE, status: 'triaging' }, body)),
      { status: 409, message: 'The import is triaging; post once triage is done' },
    );
  });

  it('Scenario: Given both a ticket number and an AVIT mapping, when the post is planned, then it is refused with 400', () => {
    const body = { confirm: true, number: 'ISST0012345', avit: 'AVIT0042599' };
    assert.deepEqual(
      refusal(() => planServiceNowPost(DONE, body)),
      { status: 400, message: 'Supply either a ServiceNow ticket number or an AVIT mapping' },
    );
  });

  for (const number of ['ISST0012345', 'SCTASK14120565'])
    it(`Scenario: Given the ticket ${number}, when the post is planned, then it only attaches the report and keeps the job mapping`, () => {
      const job = { ...DONE, avit: { 'FR-001': 'AVIT0042599' } };
      assert.deepEqual(planServiceNowPost(job, { confirm: true, number }), {
        number,
        attachmentOnly: true,
        mapping: job.avit,
      });
    });

  it('Scenario: Given an AVIT number, when the post is planned, then that AVIT is the mapping for the whole upload', () => {
    assert.deepEqual(planServiceNowPost(DONE, { confirm: true, number: 'AVIT0042599' }), {
      number: 'AVIT0042599',
      attachmentOnly: false,
      mapping: 'AVIT0042599',
    });
  });

  it('Scenario: Given no number, no AVIT and a job without either, when the post is planned, then posting is refused as disabled', () => {
    assert.deepEqual(
      refusal(() => planServiceNowPost({ ...DONE, number: null }, { confirm: true, number: '' })),
      {
        status: 400,
        message:
          'Posting to ServiceNow is disabled: enter an AVIT, ISST, or SCTASK number (or finding-id=AVIT pairs) to post.',
      },
    );
  });

  it('Scenario: Given explicit finding-id=AVIT pairs, when the post is planned, then number is null and the mapping is the parsed pairs', () => {
    const avit = 'FR-001=AVIT0042599\nFR-002=AVIT0042600';
    assert.deepEqual(
      planServiceNowPost({ ...DONE, number: 'ISST0012345' }, { confirm: true, avit }),
      {
        number: null,
        attachmentOnly: false,
        mapping: parseAvitMapping(avit),
      },
    );
  });

  it('Scenario: Given no number and no AVIT in the body, when the post is planned, then the job ticket number is used', () => {
    assert.deepEqual(planServiceNowPost({ ...DONE, number: 'ISST0012345' }, { confirm: true }), {
      number: 'ISST0012345',
      attachmentOnly: true,
      mapping: null,
    });
  });

  it('Scenario: Given no number and no AVIT in the body and a job with an AVIT mapping, when the post is planned, then the job mapping is used', () => {
    const job = { ...DONE, avit: 'AVIT0042599' };
    assert.deepEqual(planServiceNowPost(job, { confirm: true }), {
      number: undefined,
      attachmentOnly: false,
      mapping: 'AVIT0042599',
    });
  });
});

describe('Feature: sonarReportLocation names where the full report lives', () => {
  it('Scenario: Given an https report location, when it is read, then the URL itself is the location', () => {
    assert.equal(
      sonarReportLocation('https://reports.example.test/r?id=1', 'Title', null),
      'https://reports.example.test/r?id=1',
    );
  });

  for (const reportUrl of [
    'http://reports.example.test/r',
    'https://u:p@reports.example.test/',
    'https://u@reports.example.test/',
    'not a url',
  ])
    it(`Scenario: Given the location ${JSON.stringify(reportUrl)}, when it is read, then it is refused with 400`, () => {
      assert.deepEqual(
        refusal(() => sonarReportLocation(reportUrl, 'Title', null)),
        { status: 400, message: LOCATION_RULE },
      );
    });

  for (const reportUrl of [undefined, null, ''])
    it(`Scenario: Given the falsy location ${JSON.stringify(reportUrl)} and a report PDF, when it is read, then the Workbench report is named by the first 200 characters of its title (sliced, not clipped) and the PDF file name`, () => {
      const title = `  ${'T'.repeat(250)}`;
      const document = { path: path.join(os.tmpdir(), 'reports', 'review.pdf') };
      assert.equal(
        sonarReportLocation(reportUrl, title, document),
        `Threatlint Workbench report "  ${'T'.repeat(198)}" (Findings; PDF review.pdf)`,
      );
    });

  it('Scenario: Given no location and no report document, when it is read, then the PDF is named unavailable', () => {
    assert.equal(
      sonarReportLocation(undefined, 'Invicti import', null),
      'Threatlint Workbench report "Invicti import" (Findings; PDF unavailable)',
    );
  });
});
