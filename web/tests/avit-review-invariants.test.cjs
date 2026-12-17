'use strict';

/**
 * Feature: one AVIT review keeps its messages, decisions, write-back arguments and cleanup.
 *
 * Characterization pins taken from the code as it is today, before reviewOne is decomposed. Each
 * scenario drives createAvitBatch with a scripted CLI and a stub model (helpers/avit-review-fixture.cjs).
 */
const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  ID,
  OTHER,
  PROFILE,
  FP_RESOLVED,
  TUNED,
  report,
  ok,
  option,
  isolateEnvironment,
  avitReviewFixture: fixture,
} = require('./helpers/avit-review-fixture.cjs');

isolateEnvironment(after);

const GOLDEN = path.join(__dirname, 'fixtures', 'avit-review-prompts.golden.json');
const failed = (stderr, code = 1) => ({ code, stdout: '', stderr });
const tuning = (status, disposition, extra = {}) => ok({ status, disposition, ...extra });
const FOLLOW_UP =
  '  ! Semgrep follow-up needed (logged for repair later): rule publish timed out\n';
const CLEAN = { works: true, sessions: 0, reports: 0 };
const { KEPT_NOTE } = require('../lib/avit-review.cjs');

function terminal(f, id = ID) {
  const done = f.final(id);
  assert.ok(done, JSON.stringify(f.items(id)));
  return done;
}

describe('Feature: a false positive closed with resolve exit code 5 keeps its terminal stage', () => {
  it('Scenario: Given the tuning proposal failed validation, when resolve exits 5, then the stage is rule-not-tuned with the tuning reason and the follow-up becomes the triage reason', async t => {
    const f = fixture(t, {
      cli: {
        'prepare-tuning': failed('ERROR: semgrep crashed'),
        resolve: { code: 5, stdout: FP_RESOLVED + FOLLOW_UP, stderr: '' },
      },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'rule-not-tuned');
    assert.equal(done.detail, 'Semgrep could not validate the proposal. semgrep crashed');
    assert.equal(done.result, 'closed');
    assert.equal(
      done.outcome.triageReason,
      'Semgrep follow-up logged for repair later: rule publish timed out',
    );
  });

  it('Scenario: Given a ready tuning proposal that resolve did not verify, when resolve exits 5, then the stage is rule-not-tuned with the follow-up text', async t => {
    const f = fixture(t, {
      cli: { resolve: { code: 5, stdout: FP_RESOLVED + FOLLOW_UP, stderr: '' } },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'rule-not-tuned');
    assert.equal(done.detail, 'Semgrep follow-up logged for repair later: rule publish timed out');
  });

  it('Scenario: Given no tuning reason and no ready proposal, when resolve exits 5 without a follow-up line, then the stage is triage-not-applied with the default follow-up text', async t => {
    const f = fixture(t, {
      cli: {
        'prepare-tuning': tuning('skipped', 'FALSE POSITIVE'),
        resolve: { code: 5, stdout: FP_RESOLVED, stderr: '' },
      },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'triage-not-applied');
    assert.equal(
      done.detail,
      'Semgrep follow-up logged for repair later: Semgrep did not confirm the scanner update.',
    );
    assert.equal(done.result, 'closed');
  });

  it('Scenario: Given a ready proposal that resolve verified, when resolve exits 5, then the stage is triage-not-applied with the follow-up text', async t => {
    const f = fixture(t, {
      cli: { resolve: { code: 5, stdout: FP_RESOLVED + TUNED + FOLLOW_UP, stderr: '' } },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'triage-not-applied');
    assert.equal(done.detail, 'Semgrep follow-up logged for repair later: rule publish timed out');
  });

  it('Scenario: Given resolve prints its own rule-not-tuned line, when it exits 5, then that line is the rule-not-tuned detail', async t => {
    const f = fixture(t, {
      cli: {
        'prepare-tuning': tuning('skipped', 'FALSE POSITIVE'),
        resolve: {
          code: 5,
          stdout: `${FP_RESOLVED}  ! Rule not tuned: fixture refused\n`,
          stderr: '',
        },
      },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'rule-not-tuned');
    assert.equal(done.detail, 'fixture refused');
  });
});

describe('Feature: the other false-positive resolve verdicts', () => {
  for (const code of [0, 3, 4, 5])
    it(`Scenario: Given resolve exits ${code} without confirming closure, when the review ends, then it is an error naming both confirmations`, async t => {
      const f = fixture(t, {
        cli: { resolve: { code, stdout: '  ✓ Attached report.pdf\n', stderr: '' } },
      });
      await f.run();
      const done = terminal(f);
      assert.equal(done.stage, 'error');
      assert.equal(
        done.detail,
        'ServiceNow did not confirm both PDF report attachment and false-positive closure.',
      );
    });

  it('Scenario: Given resolve exits 4 with attachment and closure, when the review ends, then Semgrep did not confirm tuning', async t => {
    const f = fixture(t, { cli: { resolve: { code: 4, stdout: FP_RESOLVED, stderr: '' } } });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'rule-not-tuned');
    assert.equal(done.detail, 'Semgrep did not confirm that tuning was applied.');
  });

  it('Scenario: Given resolve exits 1, when the review ends, then the CLI diagnostic is the error', async t => {
    const f = fixture(t, { cli: { resolve: failed('ERROR: ServiceNow refused the update') } });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'error');
    assert.equal(done.detail, 'ServiceNow refused the update');
  });

  it('Scenario: Given a missing Semgrep token and a skipped proposal, when a false positive closes, then triage is not applied for want of a token', async t => {
    const f = fixture(t, {
      setup: [{ name: 'Semgrep API token', configured: false, fix: 'add it' }],
      cli: { 'prepare-tuning': tuning('skipped', 'FALSE POSITIVE') },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'triage-not-applied');
    assert.equal(done.detail, 'Semgrep triage requires a configured API token.');
    assert.equal(f.command('rule-base').length, 0);
  });

  it('Scenario: Given a missing Semgrep token on a finding outside Code Security, when a false positive closes, then no triage reason is added', async t => {
    const f = fixture(t, {
      setup: [{ name: 'Semgrep API token', configured: false, fix: 'add it' }],
      target: { code_security: false },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'done');
    assert.equal(f.command('prepare-tuning').length, 0);
  });
});

describe('Feature: Semgrep tuning decisions keep their precedence', () => {
  it('Scenario: Given a blocked false-positive proposal on a deleted branch, when tuning is checked, then the review is blocked with no untuned close', async t => {
    const f = fixture(t, {
      target: { branch_deleted: true },
      cli: {
        'prepare-tuning': tuning('blocked', 'FALSE POSITIVE', {
          reason: ' Rule cannot be scoped ',
        }),
      },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'blocked');
    assert.equal(done.detail, 'Rule cannot be scoped');
    assert.equal(done.disposition, 'FALSE POSITIVE');
    assert.equal(done.result, 'blocked');
    assert.equal(f.command('resolve').length, 0);
    assert.equal(f.models.length, 1);
  });

  for (const status of ['blocked', 'refine'])
    it(`Scenario: Given a ${status} true-positive proposal, when tuning is checked, then the review is blocked as a true positive`, async t => {
      const f = fixture(t, {
        disposition: 'TRUE POSITIVE',
        cli: { 'prepare-tuning': tuning(status, 'TRUE POSITIVE', { reason: 'Shape unproved' }) },
      });
      await f.run();
      const done = terminal(f);
      assert.equal(done.stage, 'blocked');
      assert.equal(done.detail, 'Shape unproved');
      assert.equal(done.disposition, 'TRUE POSITIVE');
      assert.equal(f.models.length, 1);
    });

  it('Scenario: Given a refine false-positive proposal on a deleted branch, when tuning is checked, then the review is blocked without a repair', async t => {
    const f = fixture(t, {
      target: { branch_deleted: true },
      cli: { 'prepare-tuning': tuning('refine', 'FALSE POSITIVE') },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'blocked');
    assert.equal(done.detail, 'The tuned rule and its fixtures did not pass preflight.');
    assert.equal(f.models.length, 1);
  });

  it('Scenario: Given a blocked false-positive proposal, when tuning is checked, then the first draft closes untuned with the reason and no repair', async t => {
    const f = fixture(t, {
      cli: { 'prepare-tuning': tuning('blocked', 'FALSE POSITIVE', { reason: '   ' }) },
    });
    await f.run();
    const done = terminal(f);
    const reason = 'The tuned rule and its fixtures did not pass preflight.';
    assert.equal(done.stage, 'rule-not-tuned');
    assert.equal(done.detail, reason);
    assert.equal(f.models.length, 1);
    const resolve = f.command('resolve')[0].args;
    assert.deepEqual(resolve.slice(resolve.indexOf('--skip-rule-tuning'), -3), [
      '--skip-rule-tuning',
      '--tuning-reason',
      reason,
    ]);
  });

  it('Scenario: Given every proposal asks for refinement, when tuning is repaired, then two repairs run and the first draft closes untuned', async t => {
    const drafts = [];
    const f = fixture(t, {
      cli: {
        'prepare-tuning': args => {
          drafts.push(fs.readFileSync(option(args, '--report'), 'utf8'));
          return tuning('refine', 'FALSE POSITIVE', { reason: 'Fixture line 2 does not match' });
        },
        resolve: args => {
          drafts.push(fs.readFileSync(option(args, '--report'), 'utf8'));
        },
      },
      models: [
        report(ID, 'FALSE POSITIVE', 'First draft.\n'),
        report(ID, 'FALSE POSITIVE', 'Second draft.\n'),
        report(ID, 'FALSE POSITIVE', 'Third draft.\n'),
      ],
    });
    await f.run();
    const repairs = f.items().filter(event => event.phase === 'tuning');
    assert.deepEqual(
      repairs.map(event => [event.detail, event.attempt, event.issues]),
      [
        ['Repairing Semgrep tuning (follow-up 1/2)', 1, ['Fixture line 2 does not match']],
        ['Repairing Semgrep tuning (follow-up 2/2)', 2, ['Fixture line 2 does not match']],
      ],
    );
    assert.equal(f.models.length, 3);
    assert.equal(f.command('prepare-tuning').length, 3);
    assert.match(drafts.at(-1), /First draft\./);
    assert.match(
      drafts.at(-1),
      /\*\*Rule tuning status\*\*: Rule not tuned\. The proposed scanner change did not pass local validation\.\n$/,
    );
    assert.equal(terminal(f).detail, 'Fixture line 2 does not match');
  });

  it('Scenario: Given a fix-capable checkout, when a tuning repair runs, then prepare-fix is not called again', async t => {
    const f = fixture(t, {
      createFixPr: true,
      target: { scm: 'github' },
      cli: { 'prepare-tuning': [tuning('refine', 'FALSE POSITIVE')] },
    });
    await f.run();
    assert.equal(f.command('prepare-fix').length, 1);
    assert.equal(f.command('prepare-tuning').length, 2);
    assert.equal(terminal(f).stage, 'done');
  });

  it('Scenario: Given the tuning repair finds a true positive, when the review ends, then tuning is reset, prepare-fix runs again and the saved report is not compared with the draft', async t => {
    const f = fixture(t, {
      createFixPr: true,
      target: { scm: 'github' },
      models: [report(ID, 'FALSE POSITIVE'), report(ID, 'TRUE POSITIVE')],
      cli: {
        'prepare-tuning': [
          tuning('refine', 'FALSE POSITIVE'),
          tuning('ready', 'TRUE POSITIVE'),
          () => assert.fail('no tuning check after the overturn'),
        ],
      },
      afterSave: saved => fs.appendFileSync(saved.mdPath, '\nEdited after saving.\n'),
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'done');
    assert.equal(done.disposition, 'TRUE POSITIVE');
    assert.equal(f.command('prepare-fix').length, 2);
    assert.equal(f.command('prepare-tuning').length, 2);
    assert.ok(
      f
        .items()
        .some(
          event =>
            event.phase === 'tuning' &&
            event.detail ===
              'The Semgrep tuning revision re-examined the evidence and found a TRUE POSITIVE; continuing as a true positive (the AVIT stays open)',
        ),
    );
    assert.equal(f.command('resolve').length, 1);
    assert.equal(f.command('fix-pr').length, 1);
  });

  it('Scenario: Given the tuning repair finds a true positive but a later revision does not, when the review ends, then the reviews disagree and nothing is written', async t => {
    const f = fixture(t, {
      createFixPr: true,
      target: { scm: 'github' },
      models: [
        report(ID, 'FALSE POSITIVE'),
        report(ID, 'TRUE POSITIVE'),
        report(ID, 'FALSE POSITIVE'),
      ],
      cli: {
        'prepare-tuning': [tuning('refine', 'FALSE POSITIVE'), tuning('ready', 'TRUE POSITIVE')],
        'prepare-fix': [
          ok({ status: 'ready', issues: [] }),
          ok({ status: 'refine', phase: 'evidence', issues: ['x'], prompt: 'Look again' }),
        ],
      },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'error');
    assert.equal(
      done.detail,
      'The reviews disagree: the Semgrep tuning revision found a TRUE POSITIVE, but a later revision did not. The AVIT was not changed.',
    );
    assert.equal(f.command('resolve').length, 0);
    assert.deepEqual(f.cleaned(), CLEAN);
  });

  it('Scenario: Given the repair review fails without a cancel, when tuning is repaired, then the first draft closes untuned and says the reviewer could not finish', async t => {
    const f = fixture(t, {
      models: [report(ID, 'FALSE POSITIVE'), new Error('provider down')],
      cli: { 'prepare-tuning': tuning('refine', 'FALSE POSITIVE', { reason: 'Fixture failed.' }) },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'rule-not-tuned');
    assert.equal(
      done.detail,
      'Fixture failed. The configured reviewer could not finish the repair.',
    );
  });

  it('Scenario: Given prepare-tuning throws on a false-positive draft, when tuning is checked, then it closes untuned saying Semgrep could not check it', async t => {
    const f = fixture(t, { cli: { 'prepare-tuning': new Error('tuning exploded') } });
    await f.run();
    const done = terminal(f);
    const reason = 'Semgrep could not check the proposal. tuning exploded';
    assert.equal(done.stage, 'rule-not-tuned');
    assert.equal(done.detail, reason);
    const resolve = f.command('resolve')[0].args;
    assert.equal(option(resolve, '--tuning-reason'), reason);
  });

  it('Scenario: Given prepare-tuning throws on a true-positive draft, when tuning is checked, then the review proceeds without skipping tuning', async t => {
    const f = fixture(t, {
      disposition: 'TRUE POSITIVE',
      cli: { 'prepare-tuning': new Error('tuning exploded') },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'done');
    assert.equal(done.disposition, 'TRUE POSITIVE');
    assert.equal(f.command('resolve')[0].args.includes('--skip-rule-tuning'), false);
  });

  it('Scenario: Given prepare-tuning exits non-zero but prints a ready true positive, when the saved report differs, then the parsed tuning still guards the write', async t => {
    const f = fixture(t, {
      disposition: 'TRUE POSITIVE',
      cli: {
        'prepare-tuning': {
          code: 1,
          stdout: JSON.stringify({ status: 'ready', disposition: 'TRUE POSITIVE' }),
          stderr: 'ERROR: late failure',
        },
      },
      afterSave: saved => fs.appendFileSync(saved.mdPath, '\nEdited after saving.\n'),
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'error');
    assert.equal(
      done.detail,
      'The saved report differs from the Semgrep-validated draft. The AVIT was not changed.',
    );
    assert.equal(done.disposition, 'TRUE POSITIVE');
  });

  it('Defect, pinned as it is today: Given invalid prepare-tuning output whose disposition is outside both values on a true-positive draft, when the review ends, then that string is the disposition and resolve still runs', async t => {
    const f = fixture(t, {
      disposition: 'TRUE POSITIVE',
      cli: { 'prepare-tuning': tuning('ready', 'MAYBE') },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.disposition, 'MAYBE');
    assert.equal(done.stage, 'done');
    assert.equal(f.command('resolve').length, 1);
    assert.deepEqual(
      f
        .items()
        .filter(event => event.stage === 'resolving' && !event.action)
        .map(event => event.detail),
      ['No change for this disposition'],
    );
  });

  for (const [name, options, reason] of [
    [
      'the Semgrep API token is missing',
      { setup: [{ name: 'Semgrep API token', configured: false, fix: 'add it' }] },
      'The Semgrep API token is unavailable.',
    ],
    [
      'the Semgrep CLI is missing',
      { semgrep: null },
      'The Semgrep CLI is unavailable for fixture validation.',
    ],
  ])
    it(`Scenario: Given ${name}, when a blocked proposal closes untuned, then the unavailable reason replaces the proposal's reason and no rule base is read`, async t => {
      const f = fixture(t, {
        ...options,
        cli: { 'prepare-tuning': tuning('blocked', 'FALSE POSITIVE', { reason: 'own reason' }) },
      });
      await f.run();
      const done = terminal(f);
      assert.equal(done.stage, 'rule-not-tuned');
      assert.equal(done.detail, reason);
      assert.equal(f.command('rule-base').length, 0);
    });
});

describe('Feature: every way out of a review removes its checkout, session and report', () => {
  const cases = [
    ['fetch throws', { cli: { fetch: new Error('spawn failed') } }, 'error', 'spawn failed'],
    [
      'fetch fails',
      { cli: { fetch: failed('ERROR: AVIT not readable') } },
      'error',
      'AVIT not readable',
    ],
    [
      'the AVIT is outside the CodeSecurity view',
      { cli: { fetch: failed('ERROR: AVIT is not in the CodeSecurity view') } },
      'out-of-scope',
      'AVIT is not in the CodeSecurity view',
    ],
    [
      'checkout throws',
      { cli: { checkout: new Error('clone crashed') } },
      'error',
      'clone crashed',
    ],
    [
      'checkout fails',
      { cli: { checkout: failed('ERROR: access denied') } },
      'error',
      'access denied',
    ],
    [
      'the repository was removed',
      { cli: { checkout: failed('ERROR: repository svc was not found') } },
      'done',
      'Closed: repository removed (no report)',
    ],
    ['the first review throws', { models: [new Error('model down')] }, 'error', 'model down'],
    [
      'prepare-fix throws',
      {
        createFixPr: true,
        target: { scm: 'github' },
        cli: { 'prepare-fix': new Error('prep crashed') },
      },
      'error',
      'prep crashed',
    ],
    ['saving the report throws', { saveError: new Error('disk full') }, 'error', 'disk full'],
    [
      'the saved report differs',
      { afterSave: saved => fs.appendFileSync(saved.mdPath, 'x') },
      'error',
      'The saved report differs from the Semgrep-validated draft. The AVIT was not changed.',
    ],
    [
      'the PDF is missing',
      {
        convertToPdf: async () => {
          throw new Error('no converter');
        },
      },
      'error',
      'The PDF report could not be generated (check Python 3 or THREATLINT_PYTHON); nothing was attached or closed',
    ],
    [
      'tuning is blocked',
      {
        target: { branch_deleted: true },
        cli: { 'prepare-tuning': tuning('blocked', 'FALSE POSITIVE') },
      },
      'blocked',
      'The tuned rule and its fixtures did not pass preflight.',
    ],
    [
      'resolve throws',
      { cli: { resolve: new Error('write-back crashed') } },
      'error',
      // The finished review is kept as a copy for a write-back retry; the originals are still removed.
      `The ServiceNow update did not complete: write-back crashed. ServiceNow may or may not have applied this PATCH; check the record before retrying. ${KEPT_NOTE}`,
    ],
    [
      'resolve is killed by a signal',
      { cli: { resolve: { code: null, stdout: '', stderr: 'KeyboardInterrupt\n' } } },
      'error',
      `The ServiceNow update was interrupted before it finished: KeyboardInterrupt. ServiceNow may or may not have applied this PATCH; check the record before retrying. ${KEPT_NOTE}`,
    ],
    [
      'resolve crashes without an ERROR line',
      { cli: { resolve: { code: 1, stdout: '', stderr: 'Traceback\nKeyError: 1\n' } } },
      'error',
      `The ServiceNow update stopped unexpectedly: KeyError: 1. ${KEPT_NOTE}`,
    ],
    [
      'fix-pr throws',
      {
        createFixPr: true,
        disposition: 'TRUE POSITIVE',
        target: { scm: 'github', kind: 'sca' },
        cli: { 'fix-pr': new Error('pr crashed') },
      },
      'error',
      'Report attached, but the fix PR command could not complete. Retry after checking the Workbench connection.',
    ],
    ['the run is cancelled during the review', { cancelInModel: true }, 'cancelled', 'Cancelled'],
  ];
  for (const [name, options, stage, detail] of cases)
    it(`Scenario: Given ${name}, when the review ends, then the final event is ${stage} and the work directory, session and report are gone`, async t => {
      const controller = new AbortController();
      const f = fixture(t, {
        ...options,
        onModel: options.cancelInModel ? () => controller.abort() : options.onModel,
      });
      await f.run([ID], {}, controller);
      const done = terminal(f);
      assert.equal(done.stage, stage);
      assert.equal(done.detail, detail);
      assert.deepEqual(f.cleaned(), CLEAN);
      assert.equal(f.removals.length, 1);
    });

  it('Scenario: Given saving the history fails during cleanup, when the batch continues, then a cleanup warning is sent and the next AVIT is reviewed', async t => {
    const f = fixture(t);
    let failNext = false;
    const remove = f.store.sessions.delete.bind(f.store.sessions);
    f.store.sessions.delete = id => {
      failNext = true;
      return remove(id);
    };
    const save = f.store.save;
    f.store.save = () => {
      if (failNext) {
        failNext = false;
        throw new Error('disk full');
      }
      return save();
    };
    await f.run([ID, OTHER], { execution: { maxConcurrency: 1 } });
    const warnings = f.events.filter(event => event.action === 'cleanup-warning');
    assert.deepEqual(
      warnings.map(event => [event.avit, event.stage, event.detail]),
      [
        [ID, 'info', 'Workspace history cleanup could not be saved. The batch will continue.'],
        [OTHER, 'info', 'Workspace history cleanup could not be saved. The batch will continue.'],
      ],
    );
    assert.equal(terminal(f, OTHER).stage, 'done');
  });

  it('Scenario: Given removing the local report fails, when the review ends, then a cleanup warning is sent after the final event', async t => {
    const f = fixture(t);
    f.reports.remove = () => {
      throw new Error('locked');
    };
    await f.run();
    const items = f.items();
    const warning = items.findIndex(event => event.action === 'cleanup-warning');
    assert.equal(
      items[warning].detail,
      'Local report cleanup needs attention. The batch will continue.',
    );
    assert.ok(warning > items.findIndex(event => event.done));
  });
});

describe('Feature: checkout outcomes keep their messages', () => {
  it('Scenario: Given an AVIT that names no repository, when the review runs, then it validates from the AVIT evidence in an existing empty repository folder', async t => {
    const f = fixture(t, {
      cli: {
        checkout: {
          code: 1,
          stdout: 'AVIT names no repository',
          stderr: 'ERROR: repository not found',
        },
      },
      onModel: args => assert.equal(fs.existsSync(args.repoPath), true),
    });
    await f.run();
    assert.ok(
      f
        .items()
        .some(
          event =>
            event.stage === 'triage' &&
            event.detail === 'No repository on this AVIT; validating from its own evidence',
        ),
    );
    assert.equal(f.command('close-removed').length, 0);
    assert.equal(f.models.length, 1);
  });

  it('Scenario: Given the repository was removed, when it is closed, then close-removed runs without a signal and the AVIT is closed with no report', async t => {
    const f = fixture(t, { cli: { checkout: failed('ERROR: repository svc was not found') } });
    await f.run();
    const [call] = f.command('close-removed');
    assert.deepEqual(call.args, ['avit', 'close-removed', ID, '--yes', '--aws-profile', PROFILE]);
    assert.equal(call.options.signal, undefined);
    assert.ok(
      f
        .items()
        .some(
          event =>
            event.stage === 'resolving' &&
            event.detail === 'Repository not found; confirming it was deleted',
        ),
    );
    const done = terminal(f);
    assert.equal(done.disposition, 'REPO REMOVED');
    assert.equal(done.result, 'closed');
    assert.equal(f.models.length, 0);
  });

  it('Scenario: Given the removed repository cannot be closed, when the review ends, then both diagnostics form the error', async t => {
    const f = fixture(t, {
      cli: {
        checkout: failed('ERROR: repository svc was not found'),
        'close-removed': failed('ERROR: Azure DevOps still lists it'),
      },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'error');
    assert.equal(done.detail, 'repository svc was not found (Azure DevOps still lists it)');
    assert.equal(Object.hasOwn(done, 'disposition'), true);
    assert.equal(done.disposition, undefined);
  });

  it('Scenario: Given the AVIT is outside the CodeSecurity view, when fetch fails, then it is out of scope and skipped with no checkout', async t => {
    const f = fixture(t, { cli: { fetch: failed('ERROR: AVIT is not in the CodeSecurity view') } });
    await f.run();
    const done = terminal(f);
    assert.equal(done.result, 'skipped');
    assert.equal(f.command('checkout').length, 0);
  });
});

describe('Feature: evidence and patch follow-ups keep their limits and messages', () => {
  const fixable = {
    createFixPr: true,
    disposition: 'TRUE POSITIVE',
    target: { scm: 'github', kind: 'sca' },
  };
  const refine = (extra = {}) =>
    ok({
      status: 'refine',
      issues: ['Caller unchecked', 'Sink unclear'],
      prompt: 'Check the caller',
      ...extra,
    });

  it('Scenario: Given prepare-fix exits non-zero, when the evidence is checked, then the review fails naming the diagnostic', async t => {
    const f = fixture(t, { ...fixable, cli: { 'prepare-fix': failed('ERROR: bad draft', 2) } });
    await f.run();
    assert.equal(
      terminal(f).detail,
      'The evidence and proposed fix could not be checked: bad draft',
    );
  });

  it('Scenario: Given prepare-fix prints an unknown status, when the evidence is checked, then the review fails naming its output', async t => {
    const line = JSON.stringify({ status: 'maybe', issues: [] });
    const f = fixture(t, { ...fixable, cli: { 'prepare-fix': ok(line) } });
    await f.run();
    assert.equal(terminal(f).detail, `The evidence and proposed fix could not be checked: ${line}`);
  });

  it('Scenario: Given a refine status with no prompt, when the evidence is checked, then the review fails for want of follow-up instructions', async t => {
    const f = fixture(t, { ...fixable, cli: { 'prepare-fix': refine({ prompt: '  ' }) } });
    await f.run();
    assert.equal(
      terminal(f).detail,
      'The evidence investigation did not return follow-up instructions',
    );
  });

  // Evidence that still fails validation leaves an unvalidated report attached: an error. Validated evidence without
  // a valid patch only lacks the automatic fix: the fix-not-prepared warning, counted with its open AVIT.
  for (const [phase, action, stage, result] of [
    ['evidence', 'Investigating the finding evidence', 'error', 'error'],
    ['patch', 'Preparing the proposed fix', 'fix-not-prepared', 'noted'],
  ])
    it(`Scenario: Given ${phase} refinement every time, when follow-ups run, then two run, the third refine falls through and the fix PR ends as ${stage}`, async t => {
      const f = fixture(t, { ...fixable, cli: { 'prepare-fix': () => refine({ phase }) } });
      await f.run();
      const followups = f.items().filter(event => event.phase === phase);
      assert.deepEqual(
        followups.map(event => [event.detail, event.attempt, event.issues]),
        [
          [`${action} (follow-up 1/2)`, 1, ['Caller unchecked', 'Sink unclear']],
          [`${action} (follow-up 2/2)`, 2, ['Caller unchecked', 'Sink unclear']],
        ],
      );
      assert.equal(f.models.length, 3);
      assert.equal(f.models[1].userMessage.endsWith('\n\nCheck the caller'), true);
      assert.equal(f.command('prepare-fix').length, 3);
      assert.equal(f.command('fix-pr').length, 0);
      const done = terminal(f);
      assert.equal(done.stage, stage);
      assert.equal(done.result, result);
      assert.equal(
        done.detail,
        'Report attached, but evidence investigation could not produce a validated fix: Caller unchecked • Sink unclear',
      );
      assert.deepEqual(done.outcome.pullRequest, {
        status: 'blocked',
        reason: 'Caller unchecked • Sink unclear',
      });
    });

  it('Scenario: Given unverified refinement, when the true positive is attached, then the fix PR is blocked pending evidence as information', async t => {
    const f = fixture(t, {
      ...fixable,
      cli: { 'prepare-fix': () => refine({ unverified: true }) },
    });
    await f.run();
    const done = terminal(f);
    assert.equal(done.stage, 'info');
    assert.equal(
      done.detail,
      'Report attached. Fix PR blocked pending evidence. Caller unchecked • Sink unclear',
    );
  });

  for (const [name, preparation, reason] of [
    [
      'no reason and no issues',
      { status: 'skipped', issues: [] },
      'This checkout cannot support an automatic source-fix PR',
    ],
    ['issues', { status: 'skipped', issues: ['No diff', 'Binary file'] }, 'No diff; Binary file'],
    ['a reason', { status: 'skipped', reason: 'Generated code', issues: ['x'] }, 'Generated code'],
  ])
    it(`Scenario: Given prepare-fix skipped with ${name}, when the true positive is attached, then an information step names the reason and the review is done`, async t => {
      const f = fixture(t, { ...fixable, cli: { 'prepare-fix': ok(preparation) } });
      await f.run();
      const info = f.items().find(event => event.stage === 'info');
      assert.equal(info.detail, reason);
      assert.deepEqual(info.pullRequest, { status: 'skipped', reason });
      assert.equal(info.done, undefined);
      assert.equal(terminal(f).stage, 'done');
      assert.equal(f.command('fix-pr').length, 0);
    });

  it('Scenario: Given fix-pr finds an existing pull request, when the true positive is attached, then the step says so', async t => {
    const f = fixture(t, {
      ...fixable,
      cli: { 'fix-pr': ok({ status: 'existing', url: 'https://github.com/org/svc/pull/7' }) },
    });
    await f.run();
    const step = f.items().find(event => event.action === 'pull-request');
    assert.equal(step.stage, 'fix-pr');
    assert.equal(step.detail, 'Existing fix PR found');
    assert.equal(terminal(f).stage, 'done');
  });

  it('Scenario: Given fix-pr prints invalid output, when the true positive is attached, then the error names the output', async t => {
    const f = fixture(t, { ...fixable, cli: { 'fix-pr': ok('not json') } });
    await f.run();
    assert.equal(
      terminal(f).detail,
      'Report attached, but the fix PR could not be opened: not json',
    );
  });
});

describe('Feature: resolve receives exactly today’s arguments', () => {
  it('Scenario: Given a validated false positive, when resolve runs, then its arguments are in today’s order with the profile last', async t => {
    const f = fixture(t);
    await f.run();
    const { args, options } = f.command('resolve')[0];
    const saved = f.saved[0];
    const repo = option(f.command('checkout')[0].args, '--dir');
    assert.deepEqual(args, [
      'avit',
      'resolve',
      ID,
      '--report',
      saved.mdPath,
      '--pdf',
      saved.pdfPath,
      '--attachment-name',
      option(args, '--attachment-name'),
      '--checkout',
      repo,
      '--yes',
      '--aws-profile',
      PROFILE,
    ]);
    assert.equal(options.signal, undefined);
  });

  it('Scenario: Given a missing token and a tuning reason, when resolve runs, then --skip-semgrep wins and no tuning flag is sent', async t => {
    const f = fixture(t, {
      setup: [{ name: 'Semgrep API token', configured: false, fix: 'add it' }],
      cli: { 'prepare-tuning': tuning('blocked', 'FALSE POSITIVE') },
    });
    await f.run();
    const { args } = f.command('resolve')[0];
    assert.deepEqual(args.slice(11), ['--skip-semgrep', '--yes', '--aws-profile', PROFILE]);
  });

  it('Scenario: Given a 2,000-character tuning reason, when resolve runs, then the reason sent is its first 1,500 characters', async t => {
    const reason = 'r'.repeat(2000);
    const f = fixture(t, {
      cli: { 'prepare-tuning': tuning('blocked', 'FALSE POSITIVE', { reason }) },
    });
    await f.run();
    const { args } = f.command('resolve')[0];
    assert.deepEqual(args.slice(11), [
      '--skip-rule-tuning',
      '--tuning-reason',
      reason.slice(0, 1500),
      '--yes',
      '--aws-profile',
      PROFILE,
    ]);
    assert.equal(terminal(f).detail, reason);
  });

  it('Scenario: Given a ready fix for a true positive, when resolve runs, then --keep-checkout comes before --yes and fix-pr follows without a signal', async t => {
    const f = fixture(t, {
      createFixPr: true,
      disposition: 'TRUE POSITIVE',
      target: { scm: 'github' },
    });
    await f.run();
    const { args } = f.command('resolve')[0];
    assert.deepEqual(args.slice(11), ['--keep-checkout', '--yes', '--aws-profile', PROFILE]);
    const fix = f.command('fix-pr')[0];
    assert.equal(fix.options.signal, undefined);
    assert.deepEqual(fix.args.slice(0, 3), ['avit', 'fix-pr', ID]);
  });

  for (const [name, options, detail] of [
    ['a ready false positive', {}, 'Attaching the report, closing the AVIT, and tuning Semgrep'],
    [
      'a skipped false positive',
      { cli: { 'prepare-tuning': tuning('skipped', 'FALSE POSITIVE') } },
      'Attaching the report and closing the AVIT',
    ],
    [
      'a true positive',
      { disposition: 'TRUE POSITIVE' },
      'Attaching the report and adding the true-positive work note',
    ],
  ])
    it(`Scenario: Given ${name}, when write-back starts, then the resolving step says what it will do`, async t => {
      const f = fixture(t, options);
      await f.run();
      assert.equal(
        f.items().find(event => event.stage === 'resolving' && !event.action).detail,
        detail,
      );
    });

  it('Scenario: Given two reviews writing back, when each resolve runs, then its attachment name is issued after its resolving step and names rise in write-back order', async t => {
    const seen = [];
    const f = fixture(t, {
      cli: {
        resolve: (args, _options, context) => {
          const id = args[2];
          // Waiting for the shared update lane (when the other review holds it) is not the resolving step.
          const resolving = context.events.filter(
            event =>
              event.avit === id &&
              event.stage === 'resolving' &&
              !event.action &&
              !event.detail.startsWith('Waiting for another service update'),
          );
          assert.equal(resolving.length, 1, 'the resolving step comes before resolve');
          const name = option(args, '--attachment-name');
          const stamp = /-(\d{8}T\d{12})Z\.pdf$/.exec(name)[1];
          const iso = `${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 11)}:${stamp.slice(11, 13)}:${stamp.slice(13, 15)}.${stamp.slice(15, 18)}Z`;
          assert.ok(Date.parse(iso) >= Date.parse(resolving[0].at));
          seen.push(stamp);
        },
      },
    });
    await f.run([ID, OTHER], { execution: { maxConcurrency: 2 } });
    assert.equal(seen.length, 2);
    assert.ok(seen[0] < seen[1], seen.join(' '));
  });

  it('Scenario: Given an abort after write-back started, when resolve finishes, then the review is done, not cancelled', async t => {
    const controller = new AbortController();
    const f = fixture(t, {
      cli: {
        resolve: () => {
          controller.abort();
        },
      },
    });
    await f.run([ID], {}, controller);
    assert.equal(terminal(f).stage, 'done');
  });

  it('Scenario: Given a bad AVIT list, when the batch runs, then it is refused with today’s message before any CLI call or item event', async t => {
    const f = fixture(t);
    await assert.rejects(f.run(['BAD']), error => {
      assert.equal(error.status, 400);
      assert.equal(
        error.message,
        'Not an AVIT, SCTASK, ISST, or RITM number: BAD (expected AVIT plus 7 to 15 digits, e.g. AVIT000000095938462; SCTASK plus 7 to 10 digits, e.g. SCTASK14120565; ISST plus 7 to 15 digits, e.g. ISST0012345; or RITM plus 7 to 10 digits, e.g. RITM0012345)',
      );
      return true;
    });
    assert.equal(f.calls.length, 0);
    assert.equal(f.events.length, 0);
  });
});

describe('Feature: the reviewer prompts stay byte-exact', () => {
  const golden = JSON.parse(fs.readFileSync(GOLDEN, 'utf8'));
  for (const prepareFix of [false, true])
    for (const ruleBase of [false, true])
      for (const line of [false, true]) {
        const key = `prepareFix=${prepareFix} ruleBase=${ruleBase} line=${line}`;
        it(`Scenario: Given ${key}, when the first review starts, then its user message equals the golden text with the checkout path normalised`, async t => {
          const f = fixture(t, {
            createFixPr: prepareFix,
            target: { line: line ? '3' : '0', ...(prepareFix ? { scm: 'github' } : {}) },
            cli: ruleBase ? {} : { 'rule-base': failed('ERROR: no live rule') },
          });
          await f.run();
          const [first] = f.models;
          assert.equal(
            first.userMessage.split(first.repoPath).join('<repo>'),
            golden.userMessages[key],
          );
        });
      }

  it('Scenario: Given validation text and a prior report that forge their closing tags, when the tuning repair starts, then its prompt equals the golden text', async t => {
    const f = fixture(t, {
      models: [golden.repairDraft],
      cli: {
        'prepare-tuning': [tuning('refine', 'FALSE POSITIVE', { reason: golden.repairReason })],
      },
    });
    await f.run();
    const [first, repair] = f.models;
    assert.equal(repair.userMessage.startsWith(`${first.userMessage}\n\n`), true);
    assert.equal(repair.userMessage.slice(first.userMessage.length + 2), golden.tuningRepairPrompt);
  });
});
