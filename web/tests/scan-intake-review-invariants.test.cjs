'use strict';

// Reviewed scanner policies (scanner-policies.cjs), DefectDojo and SonarQube review batches
// (scanner-batch.cjs) and the Python CLI launcher they share (python-cli.cjs runCli).

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-intake-review-'));
process.env.THREATLINT_HOME = path.join(SANDBOX, 'home');

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { createScannerPolicies } = require('../lib/scanner-policies.cjs');
const { filterArgs } = require('../lib/scanner-batch.cjs');
const avitBatch = require('../lib/avit-batch.cjs');
const { startWorkbench } = require('./helpers/workbench.cjs');
// Stands in for the Python PDF export, so no interpreter is started.
const { convertToPdf } = require('./helpers/pdf.cjs');

after(() => {
  fs.rmSync(SANDBOX, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
});

const FOREVER = '9999-12-31';
const WINDOWS_MODES = process.platform === 'win32' && 'file modes are not enforced on Windows';
const PYTHON_CLI = require.resolve('../lib/python-cli.cjs');

function temporaryDirectory(t, prefix) {
  const root = fs.mkdtempSync(path.join(SANDBOX, prefix));
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  });
  return root;
}

function withEnvironment(t, values) {
  const previous = Object.fromEntries(Object.keys(values).map(name => [name, process.env[name]]));
  const apply = entries => {
    for (const [name, value] of Object.entries(entries)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  };
  apply(values);
  t.after(() => apply(previous));
}

/** A repository with one reviewed lock file, a state directory and a session for it. */
function policyFixture(t) {
  const root = temporaryDirectory(t, 'policies-');
  const repo = path.join(root, 'repo');
  const state = path.join(root, 'state');
  fs.mkdirSync(path.join(repo, 'sub'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'package-lock.json'), '{"lockfileVersion":3}');
  fs.writeFileSync(path.join(repo, 'sub', 'file.txt'), 'reviewed');
  fs.writeFileSync(path.join(root, 'outside.txt'), 'outside');
  const session = { repoPath: repo };
  const target = relative => ({ path: relative, kind: 'vulnerabilities', rule: 'CVE-2026-1111' });
  const file = path.join(state, 'reviewed-scanner-policies.json');
  return { root, repo, state, session, target, file };
}

function trySymlink(t, target, link, type) {
  try {
    fs.symlinkSync(target, link, type);
    return true;
  } catch (error) {
    t.skip(`symlinks cannot be created here (${error.code})`);
    return false;
  }
}

describe('Feature: reviewed scanner policies', () => {
  it(
    'Scenario: Given a reviewed file, when its policy is saved, then the record is bound to the ' +
      'real repository and the sha256 of the file bytes',
    t => {
      const { repo, state, session, target, file } = policyFixture(t);
      const policies = createScannerPolicies(state);
      const saved = policies.save(session, target('package-lock.json'), FOREVER, 'r1', 'FR-001');
      assert.equal(saved, true);
      const [record] = JSON.parse(fs.readFileSync(file, 'utf8'));
      const bytes = fs.readFileSync(path.join(repo, 'package-lock.json'));
      assert.deepEqual(record, {
        repository: fs.realpathSync(repo),
        path: 'package-lock.json',
        kind: 'vulnerabilities',
        id: 'CVE-2026-1111',
        purl: null,
        fileHash: crypto.createHash('sha256').update(bytes).digest('hex'),
        expires: FOREVER,
        reportId: 'r1',
        findingId: 'FR-001',
      });
      assert.deepEqual(fs.readdirSync(state), ['reviewed-scanner-policies.json']);
    },
  );

  it(
    'Scenario: Given an unsafe target, when a policy is saved, then it is refused and ' +
      'nothing is written',
    t => {
      const { root, repo, state, session, target, file } = policyFixture(t);
      fs.writeFileSync(path.join(repo, 'large.bin'), Buffer.alloc(1024 * 1024 + 1));
      const policies = createScannerPolicies(state);
      const refused = [
        path.join(repo, 'package-lock.json'),
        '../outside.txt',
        './package-lock.json',
        'sub/../package-lock.json',
        'sub',
        'missing.json',
        'large.bin',
      ];
      for (const relative of refused) {
        const saved = policies.save(session, target(relative), FOREVER, 'r', 'FR-1');
        assert.equal(saved, false, relative);
      }
      const imported = { repoPath: repo, provenance: { kind: 'scan-import' } };
      const lock = target('package-lock.json');
      assert.equal(policies.save(imported, lock, FOREVER, 'r', 'FR-1'), false);
      assert.equal(policies.save(null, lock, FOREVER, 'r', 'FR-1'), false);
      const stateless = createScannerPolicies(null);
      assert.equal(stateless.save(session, lock, FOREVER, 'r', 'FR-1'), false);
      assert.equal(fs.existsSync(file), false);
      assert.ok(fs.existsSync(path.join(root, 'outside.txt')));
    },
  );

  it('Scenario: Given a symlinked file, when a policy is saved, then it is refused', t => {
    const { repo, state, session, target, file } = policyFixture(t);
    const link = path.join(repo, 'linked.json');
    if (!trySymlink(t, path.join(repo, 'package-lock.json'), link, 'file')) return;
    const policies = createScannerPolicies(state);
    assert.equal(policies.save(session, target('linked.json'), FOREVER, 'r', 'FR-1'), false);
    assert.equal(fs.existsSync(file), false);
  });

  it(
    'Scenario: Given a directory link that leaves the repository, when a policy for a file ' +
      'under it is saved, then its real path is outside and it is refused',
    t => {
      const { root, repo, state, session, target, file } = policyFixture(t);
      const outside = path.join(root, 'elsewhere');
      fs.mkdirSync(outside);
      fs.writeFileSync(path.join(outside, 'package-lock.json'), '{}');
      // A junction needs no privilege on Windows; other platforms ignore the type.
      if (!trySymlink(t, outside, path.join(repo, 'escape'), 'junction')) return;
      const policies = createScannerPolicies(state);
      const saved = policies.save(
        session,
        target('escape/package-lock.json'),
        FOREVER,
        'r',
        'FR-1',
      );
      assert.equal(saved, false);
      assert.equal(fs.existsSync(file), false);
    },
  );

  it(
    'Scenario: Given a Windows-style relative path, when a policy is saved, then it is stored ' +
      'with forward slashes',
    t => {
      const { state, session, target } = policyFixture(t);
      const policies = createScannerPolicies(state);
      assert.equal(policies.save(session, target('sub\\file.txt'), FOREVER, 'r', 'FR-1'), true);
      assert.deepEqual(
        policies.forSession(session).map(entry => entry.path),
        ['sub/file.txt'],
      );
    },
  );

  it(
    'Scenario: Given saved policies, when a session asks for them, then only unexpired ones for ' +
      'its own repository come back, without the repository path, and survive a restart',
    t => {
      const { root, state, session, target } = policyFixture(t);
      const other = path.join(root, 'other');
      fs.mkdirSync(other);
      fs.writeFileSync(path.join(other, 'package-lock.json'), '{}');
      const policies = createScannerPolicies(state);
      policies.save(session, target('package-lock.json'), FOREVER, 'r1', 'FR-001');
      const expired = { ...target('sub/file.txt'), rule: 'OLD' };
      policies.save(session, expired, '2000-01-01', 'r1', 'FR-002');
      policies.save({ repoPath: other }, target('package-lock.json'), FOREVER, 'r2', 'FR-003');
      policies.save(session, target('package-lock.json'), FOREVER, 'r3', 'FR-004');
      const reloaded = createScannerPolicies(state);
      const visible = reloaded.forSession(session);
      const listed = visible.map(entry => [entry.path, entry.reportId]);
      assert.deepEqual(listed, [['package-lock.json', 'r3']]);
      assert.ok(visible.every(entry => !Object.hasOwn(entry, 'repository')));
      assert.deepEqual(reloaded.forSession(null), []);
    },
  );

  it('Scenario: Given 2000 saved policies, when another is saved, then the limit refuses it', t => {
    const { state, session, target, file } = policyFixture(t);
    fs.mkdirSync(state, { recursive: true });
    const entry = index => ({ repository: 'x', path: `f${index}` });
    const filler = Array.from({ length: 2000 }, (_, index) => entry(index));
    fs.writeFileSync(file, JSON.stringify(filler));
    const policies = createScannerPolicies(state);
    const lock = target('package-lock.json');
    assert.throws(
      () => policies.save(session, lock, FOREVER, 'r', 'FR-1'),
      /Reviewed scanner policy limit reached/,
    );
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).length, 2000);
  });

  it(
    'Scenario: Given a saved policy on POSIX, when it is written, then the file is owner-only',
    { skip: WINDOWS_MODES },
    t => {
      const { state, session, target, file } = policyFixture(t);
      const lock = target('package-lock.json');
      createScannerPolicies(state).save(session, lock, FOREVER, 'r', 'FR-1');
      // Exact: the new temporary file is created with the open mode 0o600, then renamed.
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    },
  );
});

describe('Feature: scanner review batches', () => {
  const SECRET = 'Zq81LmPx44TrW9kdQ2';

  function fakeCli(calls) {
    return async args => {
      calls.push(args);
      const [, command, reference] = args;
      if (command === 'fetch') {
        fs.writeFileSync(args[args.indexOf('-o') + 1], `## ${reference} — finding\n`);
        return { code: 0, stdout: '', stderr: '' };
      }
      if (command === 'checkout') {
        const repo = args[args.indexOf('--dir') + 1];
        fs.mkdirSync(path.join(repo, 'config'), { recursive: true });
        fs.writeFileSync(path.join(repo, 'config', 'app.yaml'), `api_token: ${SECRET}\n`);
        const target = { name: 'web', branch: 'main', file_path: 'config/app.yaml' };
        return { code: 0, stdout: `${JSON.stringify(target)}\n`, stderr: '' };
      }
      throw new Error(`unexpected CLI call ${args.join(' ')}`);
    };
  }

  const report = reference =>
    [
      '# FP Review',
      '',
      '#### [FR-001] — finding',
      `**Original finding**: ${reference}; rule.x; Semgrep; config/app.yaml:1`,
      '**Disposition**: TRUE POSITIVE',
      '**Severity**: HIGH',
      '**Confidence**: CONFIRMED',
      `**Evidence**: config/app.yaml:1 holds the live token ${SECRET}.`,
      '',
    ].join('\n');

  async function runBatch(t, message, runProvider) {
    const calls = [];
    const harness = await startWorkbench(t, {
      env: {
        THREATLINT_DOJO_URL: 'https://dojo.example.test',
        THREATLINT_DOJO_TOKEN: 'dojo-token-0123',
      },
      runProvider,
      integrations: { convertToPdf, threatlintCli: fakeCli(calls) },
    });
    const socket = await harness.connect();
    const events = await harness.run(socket, {
      action: 'run_scanner_batch',
      tool: 'dojo',
      provider: 'lmstudio',
      model: 'fixture',
      ...message,
    });
    return { harness, calls, events };
  }

  function filesUnder(directory) {
    if (!fs.existsSync(directory)) return [];
    return fs.readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
      const full = path.join(directory, entry.name);
      return entry.isDirectory() ? filesUnder(full) : [full];
    });
  }

  it(
    'Scenario: Given a reviewed and a failed finding, when the batch ends, then both checkouts ' +
      'and review sessions are deleted and the credential value is redacted from the report',
    async t => {
      const provider = async args => {
        if (args.userMessage.includes('DOJO-1202')) throw new Error('synthetic model failure');
        return report('DOJO-1201');
      };
      // Records each deletion and passes it through to the real fs.rmSync.
      const removals = t.mock.method(fs, 'rmSync');
      const { harness, calls, events } = await runBatch(t, { references: '1201,1202' }, provider);
      const items = events.filter(event => event.type === 'scanner_item' && event.done);
      const final = Object.fromEntries(items.map(event => [event.reference, event]));
      assert.equal(final['DOJO-1201'].stage, 'reported');
      assert.match(final['DOJO-1201'].detail, /\(1 credential value redacted\)/);
      assert.equal(final['DOJO-1202'].stage, 'error');
      const checkouts = calls
        .filter(args => args[1] === 'checkout')
        .map(args => args[args.indexOf('--dir') + 1]);
      assert.equal(checkouts.length, 2);
      for (const repo of checkouts) assert.equal(fs.existsSync(path.dirname(repo)), false, repo);
      // A Windows checkout can be briefly locked by a scanner or antivirus; deletion retries.
      for (const repo of checkouts) {
        const work = path.resolve(path.dirname(repo));
        const deletions = removals.mock.calls
          .filter(call => path.resolve(String(call.arguments[0])) === work)
          .map(call => call.arguments[1] || {});
        assert.ok(deletions.length >= 1, `${work} was never passed to fs.rmSync`);
        for (const options of deletions) {
          assert.equal(options.recursive, true);
          assert.equal(options.force, true);
          assert.ok(options.maxRetries >= 1, `deleting ${work} does not retry`);
        }
      }
      const sessions = [...harness.workbench.store.sessions.values()];
      const repositories = sessions.map(session => session.repoPath);
      assert.ok(
        checkouts.every(repo => !repositories.includes(repo)),
        'a session kept a checkout',
      );
      const saved = filesUnder(harness.storage).filter(file => file.endsWith('.md'));
      assert.ok(saved.length >= 1);
      for (const file of filesUnder(harness.root)) {
        assert.ok(!fs.readFileSync(file).includes(SECRET), `${file} keeps the credential value`);
      }
      assert.ok(saved.some(file => fs.readFileSync(file, 'utf8').includes('[REDACTED]')));
    },
  );

  // A profile that starts with "-" would reach argv as an option-like value; it is refused before
  // the CLI runs, as reviewSemgrepAvit refuses it.
  it(
    'Scenario: Given an AWS profile that starts with "-", when a scanner batch runs, ' +
      'then it is refused before the CLI runs',
    async t => {
      for (const awsProfile of ['--yes', '-p', '-', '--aws-profile=prod']) {
        const { calls, events } = await runBatch(t, { references: '1201', awsProfile }, async () =>
          report('DOJO-1201'),
        );
        const last = events.at(-1);
        assert.equal(last.type, 'scanner_batch_error', awsProfile);
        assert.equal(last.message, 'Invalid AWS profile name', awsProfile);
        assert.deepEqual(calls, [], awsProfile);
      }
    },
  );

  it(
    'Scenario: Given an AWS profile outside the allowed characters, when a scanner batch runs, ' +
      'then it is silently left out of argv',
    async t => {
      const { calls } = await runBatch(
        t,
        { references: '1201', awsProfile: 'bad profile;rm' },
        async () => report('DOJO-1201'),
      );
      assert.ok(calls.length >= 2);
      assert.ok(calls.every(args => !args.includes('--aws-profile')));
    },
  );

  // No filter value may start with "-": it would reach argv as an option-like value.
  it(
    'Scenario: Given a filter value that starts with "-", when fetch arguments are built, ' +
      'then it is refused, whether it is a tag, a project key or a branch-like value',
    () => {
      for (const tags of ['--yes', '-p', '-', 'web, --yes', ['web', ' -x ']]) {
        assert.throws(() => filterArgs('dojo', { tags }), /Tags may contain/, String(tags));
      }
      for (const project of ['-x', '--yes', ' --yes ', '-']) {
        assert.throws(
          () => filterArgs('sonar', { project }),
          /Not a SonarQube project key/,
          project,
        );
      }
      for (const key of ['branch', 'pullRequest', 'organization']) {
        assert.throws(() => filterArgs('sonar', { project: 'web', [key]: '-x' }), /Not a valid/);
      }
      assert.deepEqual(filterArgs('dojo', { tags: 'web-app' }), ['--tag', 'web-app']);
      assert.deepEqual(filterArgs('sonar', { project: 'org:web-app' }), [
        '--project',
        'org:web-app',
      ]);
      assert.throws(() => filterArgs('dojo', { tags: 'a;b' }), /Tags may contain/);
      assert.throws(
        () => filterArgs('dojo', { product: 3, severity: 'Urgent' }),
        /severity must be/,
      );
    },
  );
});

describe('Feature: the Python CLI launcher', () => {
  const EXISTING_PYTHONPATH = path.resolve('/existing-python-path');
  function fakeSpawn(calls) {
    return (file, args, options) => {
      const child = new EventEmitter();
      child.pid = 4242;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      child.kill = () => true;
      child.stdin = {
        written: [],
        on: () => {},
        end(data) {
          this.written.push(data);
        },
      };
      calls.push({ file, args, options, stdin: child.stdin.written });
      setImmediate(() => {
        child.stdout.emit('data', 'ok\n');
        child.emit('close', 0);
      });
      return child;
    };
  }

  it(
    'Scenario: Given a secret input and extra environment, when the CLI is launched, then the ' +
      'secret goes to stdin only and PYTHONPATH joins src with the platform delimiter',
    async t => {
      withEnvironment(t, {
        THREATLINT_PYTHON: 'fixture-python',
        // Absolute: a relative entry names the child's working folder and is left out.
        PYTHONPATH: EXISTING_PYTHONPATH,
      });
      const calls = [];
      const outcome = await avitBatch.runCli(['avit', 'fetch', 'AVIT0000001'], {
        input: 'pat-secret-value-0001',
        env: { THREATLINT_SNOW_CLIENT_SECRET: 'snow-secret-0001' },
        spawnImpl: fakeSpawn(calls),
      });
      assert.deepEqual(outcome, { code: 0, stdout: 'ok\n', stderr: '' });
      const [{ file, args, options, stdin }] = calls;
      assert.equal(file, 'fixture-python');
      const launcher = ['-P', '-c', 'from threatlint.cli import main; main()'];
      assert.deepEqual(args, [...launcher, 'avit', 'fetch', 'AVIT0000001']);
      assert.deepEqual(stdin, ['pat-secret-value-0001\n']);
      const argv = args.join(' ');
      assert.ok(!argv.includes('pat-secret-value-0001') && !argv.includes('snow-secret-0001'));
      assert.ok(!Object.values(options.env).includes('pat-secret-value-0001'));
      const source = path.resolve(__dirname, '..', '..', 'src');
      assert.equal(options.env.PYTHONPATH, [source, EXISTING_PYTHONPATH].join(path.delimiter));
      assert.equal(options.env.PYTHONIOENCODING, 'utf-8');
      assert.equal(options.env.THREATLINT_SNOW_CLIENT_SECRET, 'snow-secret-0001');
    },
  );

  it(
    'Scenario: Given no configured interpreter, when one is chosen from PATH, then the ' +
      'platform names are tried in order: python, py on Windows; python3, python elsewhere',
    t => {
      const bin = temporaryDirectory(t, 'python-bin-');
      const windows = process.platform === 'win32';
      const [first, second] = windows ? ['python.exe', 'py.exe'] : ['python3', 'python'];
      // Empty stand-ins: probing them fails, so each scores 0 and name order decides. They are
      // this test's own files, so the child-process guard allows starting exactly these two.
      require('./helpers/no-child-process.cjs').permit([
        path.join(bin, first),
        path.join(bin, second),
      ]);
      fs.writeFileSync(path.join(bin, second), '');
      withEnvironment(t, { THREATLINT_PYTHON: undefined, PATH: bin });
      const original = require.cache[PYTHON_CLI];
      const load = () => {
        delete require.cache[PYTHON_CLI];
        return require(PYTHON_CLI);
      };
      t.after(() => {
        require.cache[PYTHON_CLI] = original;
      });
      assert.equal(load().python(), path.join(bin, second));
      fs.writeFileSync(path.join(bin, first), '');
      assert.equal(load().python(), path.join(bin, first));
    },
  );
});
