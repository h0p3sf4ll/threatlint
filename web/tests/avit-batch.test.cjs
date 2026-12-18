'use strict';
process.env.THREATLINT_HOME = require('node:fs').mkdtempSync(
  require('node:path').join(require('node:os').tmpdir(), 'threatlint-home-'),
);
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { WebSocket } = require('ws');
const { createWorkbench } = require('../server.js');
const {
  redactSecrets,
  resolveOutcome,
  parseBatchInput,
  planBatch,
  terminalResult,
  outcomeActions,
  errorOf,
  avitRecordUrl,
} = require('../lib/avit-batch.cjs');
const { convertToPdf } = require('./helpers/pdf.cjs');
const { SECRETS_REMEDIATION } = require('../lib/avit-review-policy.cjs');

const FP = 'AVIT000000000000001',
  TP = 'AVIT000000000000002',
  OUT = 'AVIT000000000000003';
const SLOW = 'AVIT000000000000077';
let gate = { promise: Promise.resolve(), release: () => {} };
const holdSlowFetch = () => {
  let release;
  gate = {
    promise: new Promise(resolve => {
      release = resolve;
    }),
    release: () => release(),
  };
};
let storage;
const SECRET = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
const report = (avit, disposition) =>
  `# FP Review\n\n#### [FR-001] — finding\n**Original finding**: ${avit}; rule.x.y; Semgrep Code; app.yaml:2\n**Disposition**: ${disposition}\n**Severity**: INFO\n**Confidence**: CONFIRMED\n**Evidence**: app.yaml:2 — value ${SECRET}\n**Verified Safe Behavior**: This synthetic fixture value is never used as a provider credential on any deployment path.\nBlast radius: one rule. Acceptance criteria: x. Proposed fix: y.\n`;

it('reports the resolve failure instead of a successful checkout cleanup line', () => {
  const cleanup = '  ✓ Deleted the local checkout /tmp/threatlint-avit-example/repo\n';
  assert.equal(
    errorOf({
      code: 1,
      stdout: `  ✓ Attached report.docx\n  ! Rule not tuned: Semgrep validation failed\n${cleanup}`,
      stderr: '',
    }),
    'Rule not tuned: Semgrep validation failed',
  );
  assert.equal(
    errorOf({ code: 1, stdout: cleanup, stderr: 'ERROR: ServiceNow denied the update\n' }),
    'ServiceNow denied the update',
  );
  assert.equal(errorOf({ code: 1, stdout: cleanup, stderr: '' }), 'Command failed (exit code 1)');
  assert.equal(
    errorOf({ code: 1, stdout: `  ✓ Attached report.docx\n${cleanup}`, stderr: '' }),
    'Command failed (exit code 1)',
  );
});

it('links the AVIT record using only its own sys_id and otherwise looks up its number', () => {
  const instance = 'https://example.service-now.com',
    sysId = 'a'.repeat(32),
    referenceId = 'b'.repeat(32);
  const markdown = `## ${TP}\n\n### AVIT fields\n\n| Field | Value |\n|---|---|\n| sys_id | ${sysId} |\n\n### Referenced records\n\n| sys_id | ${referenceId} |\n`;
  const direct = new URL(avitRecordUrl(instance, TP, markdown));
  assert.equal(direct.origin, instance);
  assert.equal(direct.pathname, '/nav_to.do');
  assert.equal(direct.searchParams.get('uri'), `sn_vul_app_vulnerable_item.do?sys_id=${sysId}`);
  for (const evidence of [
    '',
    `### Referenced records\n| sys_id | ${referenceId} |\n`,
    markdown.replace(`| sys_id | ${sysId} |`, '| state | Closed |'),
  ]) {
    const fallback = new URL(avitRecordUrl(instance, TP, evidence));
    assert.equal(
      fallback.searchParams.get('uri'),
      `sn_vul_app_vulnerable_item.do?sysparm_query=number=${TP}`,
    );
  }
  assert.equal(avitRecordUrl('', TP), '');
  assert.equal(avitRecordUrl(instance, `${TP}^active=true`), '');
});

it('refuses unsafe ServiceNow record link origins', () => {
  for (const instance of [
    'javascript:alert(1)',
    'http://example.service-now.com',
    'https://user:password@example.service-now.com',
    'https://untrusted.example',
  ]) {
    assert.throws(() => avitRecordUrl(instance, TP));
  }
});

it('preserves a computed HMAC signature in a tuning pattern and masks literal credentials', t => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-signature-'));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));
  const hmac = '`sha256=${createHmac("sha256", webhookSecret).update(body).digest("hex")}`';
  const prefix = 'syntheticPrefix12345',
    suffix = 'syntheticSuffix67890';
  const quoted = 'literal12345678${getValue()}';
  const embedded = 'syntheticHmacKey012345';
  const providerToken = 'ghp_' + 'a'.repeat(30);
  fs.writeFileSync(
    path.join(repo, 'signed.test.ts'),
    [
      `    "x-hub-signature-256": ${hmac},`,
      'const label = `' + prefix + '${stage}' + suffix + '`;',
      'const value = `${use("' + embedded + '")}`;',
      'credential: "' + quoted + '",',
      'const other = ["' + providerToken + '"];',
    ].join('\n'),
  );
  const draft =
    'pattern: |\n  const signature = ' +
    hmac +
    ';\n' +
    [prefix, suffix, embedded, quoted, providerToken].join('\n');
  const result = redactSecrets(draft, repo, 'signed.test.ts');
  assert.equal(
    result.markdown,
    'pattern: |\n  const signature = ' + hmac + ';\n' + Array(5).fill('[REDACTED]').join('\n'),
  );
  assert.equal(result.count, 5);
});

it('retains masking for data files and ambiguous JavaScript template assignments', t => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-literal-'));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));
  const configValue = '`credential0123456789${config}`';
  const unfinishedValue = '`credential0123456789${lookup(';
  fs.writeFileSync(path.join(repo, 'settings.yaml'), 'token: ' + configValue);
  fs.writeFileSync(path.join(repo, 'example.js'), 'token: ' + unfinishedValue + '\n  stage\n)}`');
  const result = redactSecrets(configValue + '\n' + unfinishedValue, repo, 'example.js');
  assert.equal(result.markdown, '[REDACTED]\n[REDACTED]');
});

it('preserves a computed Python UUID suffix in rule and fixture, and redacts literal credentials', t => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-python-redaction-'));
  t.after(() => fs.rmSync(repo, { recursive: true, force: true }));
  const expression = 'uuid.uuid4().hex[:8]';
  const credential = 'syntheticCredential012345';
  const argument = 'syntheticArgument12345678';
  const field = `run = ${expression}`;
  fs.writeFileSync(
    path.join(repo, 'app.py'),
    [
      `    ${field}  # per-request suffix`,
      `key = "${credential}"`,
      `api_token = client.load("${argument}")`,
    ].join('\n'),
  );
  const proposal = [
    '**Tuned rule**:',
    '```yaml',
    'pattern-not-inside: |',
    `  ${field}`,
    '```',
    '**Tuned rule fixtures**:',
    '```python',
    field,
    '```',
  ].join('\n');
  assert.deepEqual(redactSecrets(`${proposal}\n${credential}\n${argument}`, repo, 'app.py'), {
    markdown: proposal + '\n[REDACTED]\n[REDACTED]',
    count: 2,
  });
  fs.writeFileSync(path.join(repo, 'config.yaml'), `token: ${expression}`);
  assert.equal(redactSecrets(expression, repo, 'config.yaml').markdown, '[REDACTED]');
});

describe('False positive review batch', () => {
  let wb, base;
  const calls = [],
    modelCalls = [];
  const attachmentNames = new Set();
  let semgrepTokenMissing = false,
    adoMissing = false,
    omitTuning = false,
    resolveResult = null,
    avitMarkdown = null,
    prScm = '',
    prResult = null;
  let preparationResults = [],
    tuningResults = [],
    modelReports = [],
    modelHook = null,
    checkoutOverride = {};
  const preparedReports = [],
    preparedTargets = [],
    tuningDrafts = [],
    resolvedReports = [];
  const taskAvits = {};
  before(async () => {
    const threatlintCli = async args => {
      calls.push(args);
      if (args[1] === 'fetch' && args[2] === SLOW) await gate.promise;
      if (args[0] === 'setup')
        return {
          code: 0,
          stdout: JSON.stringify([
            { name: 'ServiceNow OAuth client', configured: true },
            {
              name: 'Azure DevOps PAT',
              configured: !adoMissing,
              fix: 'threatlint ado login --organization <org>',
            },
            { name: 'Semgrep API token', configured: !semgrepTokenMissing },
          ]),
          stderr: '',
        };
      if (args[0] === 'sctask' && args[1] === 'avits') {
        if (taskAvits[args[2]] === null)
          return { code: 1, stdout: '', stderr: `ERROR: ${args[2]} was not found` };
        const avits = taskAvits[args[2]] || [FP, TP];
        return {
          code: avits.length ? 0 : 1,
          stdout: `${avits.join('\n')}\n${JSON.stringify({ sctask: args[2], avits })}\n`,
          stderr: '',
        };
      }
      if (args[0] === 'sctask' && args[1] === 'close')
        return { code: 0, stdout: `  ✓ Attached x\n  ✓ Closed ${args[2]}\n`, stderr: '' };
      const [, command, avit] = args;
      if (args[0] === 'semgrep' && command === 'rule-base') {
        fs.writeFileSync(args[args.indexOf('-o') + 1], 'rules:\n  - id: rule.x.y\n');
        return { code: 0, stdout: '✓', stderr: '' };
      }
      if (command === 'fetch') {
        if (avit === OUT)
          return {
            code: 1,
            stdout: '',
            stderr: `ERROR: None of the requested AVITs are in the AVR CodeSecurity view (${OUT}).`,
          };
        fs.writeFileSync(args[args.indexOf('-o') + 1], avitMarkdown || `## ${avit}\n`);
        return { code: 0, stdout: '✓', stderr: '' };
      }
      if (command === 'checkout') {
        const dir = args[args.indexOf('--dir') + 1];
        fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
        fs.writeFileSync(path.join(dir, 'app.yaml'), `name: svc\nAPI_KEY: "${SECRET}"\n`);
        return {
          code: 0,
          stdout: `✓ Checked out\n${JSON.stringify({ kind: 'sast', name: 'svc', branch: 'main', file_path: 'app.yaml', ...(prScm ? { scm: prScm, organization: 'contoso', project: 'project' } : {}), ...checkoutOverride })}\n`,
          stderr: '',
        };
      }
      if (command === 'fix-pr') {
        assert.ok(
          fs.existsSync(args[args.indexOf('--checkout') + 1]),
          'the checkout remains until the PR step completes',
        );
        assert.equal(
          JSON.parse(fs.readFileSync(args[args.indexOf('--target') + 1], 'utf8')).avit,
          avit,
        );
        if (prResult instanceof Error) throw prResult;
        return prResult;
      }
      if (command === 'prepare-fix') {
        const md = fs.readFileSync(args[args.indexOf('--report') + 1], 'utf8');
        assert.ok(!md.includes(SECRET), 'evidence preparation receives only a redacted draft');
        assert.ok(md.startsWith('# Finding Review'), 'the draft is normalized before assessment');
        assert.equal(
          JSON.parse(fs.readFileSync(args[args.indexOf('--target') + 1], 'utf8')).avit,
          avit,
        );
        preparedReports.push(md);
        preparedTargets.push(
          JSON.parse(fs.readFileSync(args[args.indexOf('--target') + 1], 'utf8')),
        );
        const result = preparationResults.shift() || { status: 'ready', issues: [], prompt: '' };
        return Object.hasOwn(result, 'code')
          ? result
          : { code: 0, stdout: JSON.stringify(result), stderr: '' };
      }
      if (command === 'prepare-tuning') {
        const md = fs.readFileSync(args[args.indexOf('--report') + 1], 'utf8');
        assert.ok(
          md.startsWith('# Finding Review') && !md.includes(SECRET),
          'preflight uses the normalized and redacted draft',
        );
        assert.equal(
          JSON.parse(fs.readFileSync(args[args.indexOf('--target') + 1], 'utf8')).avit,
          avit,
        );
        assert.ok(fs.existsSync(args[args.indexOf('--checkout') + 1]));
        tuningDrafts.push(md);
        const disposition = /\*\*Disposition\*\*: (FALSE POSITIVE|TRUE POSITIVE)/.exec(md)?.[1];
        const result = tuningResults.shift() || {
          status: disposition === 'FALSE POSITIVE' ? 'ready' : 'skipped',
          disposition,
        };
        return Object.hasOwn(result, 'code')
          ? result
          : { code: 0, stdout: JSON.stringify(result), stderr: '' };
      }
      if (command === 'resolve') {
        const md = fs.readFileSync(args[args.indexOf('--report') + 1], 'utf8');
        resolvedReports.push(md);
        const attachment = args[args.indexOf('--attachment-name') + 1];
        assert.match(
          attachment,
          new RegExp(`^${avit}-threatlint-fp-review-\\d{8}T\\d{12}Z\\.pdf$`),
        );
        assert.equal(
          attachmentNames.has(attachment),
          false,
          'every final report gets a new attachment name on rerun',
        );
        attachmentNames.add(attachment);
        assert.ok(
          !md.includes(SECRET),
          'the secret is redacted before the report is saved or uploaded',
        );
        assert.ok(fs.existsSync(args[args.indexOf('--pdf') + 1]));
        if (resolveResult) return resolveResult;
        return /\*\*Disposition\*\*: FALSE POSITIVE/.test(md)
          ? {
              code: 0,
              stdout:
                '  ✓ Attached x.docx\n  ✓ Closed as false positive\n  ✓ Semgrep ignored 1 finding(s)\n' +
                (omitTuning || args.includes('--skip-rule-tuning')
                  ? ''
                  : '  ✓ Rule tuning verified: synthetic.rule.tuned\n'),
              stderr: '',
            }
          : {
              code: 0,
              stdout: '  ✓ Attached x.docx\n  ✓ Work note added; AVIT left open\n',
              stderr: '',
            };
      }
      throw new Error(`unexpected ${args.join(' ')}`);
    };
    storage = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-store-'));
    wb = createWorkbench({
      storageDir: storage,
      runProvider: async args => {
        modelCalls.push(args);
        if (modelHook) await modelHook(args);
        const avit = /servicenow-(AVIT\d+)/.exec(args.userMessage)[1];
        const text =
          modelReports.shift() || report(avit, avit === FP ? 'FALSE POSITIVE' : 'TRUE POSITIVE');
        if (text instanceof Error) throw text;
        args.onEvent({ type: 'text_chunk', text });
        return text;
      },
      integrations: { convertToPdf, semgrepVersion: async () => '1.107.0', threatlintCli },
    });
    await new Promise(resolve => wb.server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${wb.server.address().port}`;
  });
  after(() => wb.close());

  for (const scm of ['azure-devops', 'github'])
    it(`opens ${scm} proposed fix PRs after successful write-back and keeps failures visible`, async t => {
      prScm = scm;
      t.after(() => {
        prScm = '';
        prResult = null;
        calls.length = 0;
      });
      const url =
        scm === 'azure-devops'
          ? 'https://dev.azure.com/contoso/project/_git/svc/pullrequest/42'
          : 'https://git.example.com/contoso/svc/pull/42';
      for (const status of ['created', 'existing', 'skipped', 'error', 'spawn-error', 'disabled']) {
        const start = calls.length;
        prResult =
          status === 'error'
            ? { code: 1, stdout: '', stderr: 'ERROR: Provider denied draft PR creation' }
            : {
                code: 0,
                stdout: JSON.stringify(
                  status === 'skipped'
                    ? { status, reason: 'No applicable proposed fix' }
                    : { status, url },
                ),
                stderr: '',
              };
        if (status === 'spawn-error') prResult = new Error('synthetic spawn failure');
        const socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
        await new Promise((resolve, reject) => {
          socket.once('open', resolve);
          socket.once('error', reject);
        });
        const events = await new Promise(resolve => {
          const seen = [];
          socket.on('message', raw => {
            const event = JSON.parse(raw);
            seen.push(event);
            if (event.type === 'avit_batch_complete' || event.type === 'avit_batch_error')
              resolve(seen);
          });
          socket.send(
            JSON.stringify({
              action: 'run_avit_batch',
              avits: TP,
              provider: 'lmstudio',
              model: 'fixture',
              createFixPr: status !== 'disabled',
            }),
          );
        });
        socket.close();
        const current = calls.slice(start);
        assert.equal(
          modelCalls
            .at(-1)
            .userMessage.includes('Wait for Threatlint to explicitly request a unified diff'),
          status !== 'disabled',
        );
        const done = events.find(event => event.type === 'avit_item' && event.done);
        assert.ok(done, JSON.stringify(events));
        assert.equal(done.stage, ['error', 'spawn-error'].includes(status) ? 'error' : 'done');
        assert.equal(done.outcome.attached, true);
        if (status === 'disabled') {
          assert.equal(
            current.some(args => args[1] === 'prepare-fix'),
            false,
          );
          assert.equal(
            current.some(args => args[1] === 'fix-pr'),
            false,
          );
          assert.equal(
            current.find(args => args[1] === 'resolve').includes('--keep-checkout'),
            false,
          );
        } else {
          assert.ok(current.find(args => args[1] === 'resolve').includes('--keep-checkout'));
          assert.ok(
            current.findIndex(args => args[1] === 'resolve') <
              current.findIndex(args => args[1] === 'fix-pr'),
          );
          if (status === 'error') assert.match(done.detail, /Report attached.*Provider denied/);
          else if (status === 'spawn-error')
            assert.match(done.detail, /Report attached.*could not complete/);
          else assert.equal(done.outcome.pullRequest.status, status);
          if (['created', 'existing'].includes(status))
            assert.ok(
              events.some(
                event => event.action === 'pull-request' && event.pullRequest.url === url,
              ),
            );
        }
      }
    });

  it('reviews, reports, and resolves each AVIT individually', async () => {
    const socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    const events = await new Promise(resolve => {
      const seen = [];
      socket.on('message', raw => {
        const event = JSON.parse(raw);
        seen.push(event);
        if (event.type === 'avit_batch_complete' || event.type === 'avit_batch_error')
          resolve(seen);
      });
      socket.send(
        JSON.stringify({
          action: 'run_avit_batch',
          avits: `${FP}\n${TP}, ${OUT}`,
          provider: 'lmstudio',
          model: 'fixture',
        }),
      );
    });
    socket.close();
    const final = Object.fromEntries(
      events
        .filter(event => event.type === 'avit_item' && event.done)
        .map(event => [event.avit, event]),
    );
    assert.equal(final[FP].stage, 'done');
    assert.equal(final[FP].disposition, 'FALSE POSITIVE');
    assert.equal(final[FP].outcome.closed, true);
    assert.equal(final[TP].stage, 'done');
    assert.equal(final[TP].outcome.leftOpen, true);
    assert.equal(final[OUT].stage, 'out-of-scope');
    assert.equal(final[FP].report, undefined, 'no local report is offered');
    const reportDirs = calls
      .filter(args => args[1] === 'resolve')
      .map(args => args[args.indexOf('--report') + 1]);
    assert.equal(new Set(reportDirs).size, 2, 'one report per AVIT');
    for (const file of reportDirs) assert.ok(!fs.existsSync(file), 'reports are not kept locally');
    assert.deepEqual(
      calls.filter(args => args[1] === 'resolve').map(args => args[2]),
      [FP, TP],
      'one closure per AVIT, in order',
    );
    assert.deepEqual(
      JSON.parse(fs.readFileSync(path.join(storage, 'sessions.json'), 'utf8')),
      [],
      'no report history kept',
    );
    for (const args of calls.filter(item => item[1] === 'checkout'))
      assert.ok(!fs.existsSync(args[args.indexOf('--dir') + 1]), 'checkouts are deleted');
  });
  it('starts a Daybreak AVIT review through Codex when no OpenAI API key is configured', async t => {
    const previousKey = process.env.OPENAI_API_KEY;
    delete process.env.OPENAI_API_KEY;
    t.after(() => {
      if (previousKey === undefined) delete process.env.OPENAI_API_KEY;
      else process.env.OPENAI_API_KEY = previousKey;
    });
    const authPath = path.join(
      process.env.CODEX_HOME
        ? path.resolve(process.env.CODEX_HOME)
        : path.join(os.homedir(), '.codex'),
      'auth.json',
    );
    const readFile = fs.readFileSync;
    // Model the ChatGPT-only sign-in without reading or changing a real login.
    t.mock.method(fs, 'readFileSync', (file, ...args) =>
      file === authPath ? '{"auth_mode":"chatgpt"}' : readFile(file, ...args),
    );
    const firstCall = modelCalls.length;
    const socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
    t.after(() => socket.close());
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    const events = await new Promise(resolve => {
      const seen = [];
      socket.on('message', raw => {
        const event = JSON.parse(raw);
        seen.push(event);
        if (event.type === 'avit_batch_complete' || event.type === 'avit_batch_error')
          resolve(seen);
      });
      socket.send(
        JSON.stringify({
          action: 'run_avit_batch',
          avits: TP,
          provider: 'daybreak',
          model: 'gpt-6-sol',
        }),
      );
    });
    assert.ok(
      events.some(event => event.type === 'avit_batch_start'),
      JSON.stringify(events),
    );
    assert.equal(
      events.some(event => event.type === 'avit_batch_error'),
      false,
    );
    assert.equal(modelCalls.length, firstCall + 1);
    const invocation = modelCalls[firstCall];
    assert.equal(invocation.provider, 'daybreak');
    assert.equal(invocation.transport, 'codex');
    assert.equal(invocation.daybreakBlue, true);
    assert.equal(invocation.model, 'gpt-6-sol');
    assert.equal(invocation.key, null);
    const final = events.find(
      event => event.type === 'avit_item' && event.avit === TP && event.done,
    );
    assert.equal(final.stage, 'done');
    assert.equal(final.result, 'noted');
  });
  it('expands an SCTASK into its AVITs, reviews each, then closes the task', async () => {
    calls.length = 0;
    const socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    const events = await new Promise(resolve => {
      const seen = [];
      socket.on('message', raw => {
        const event = JSON.parse(raw);
        seen.push(event);
        if (event.type === 'avit_batch_complete' || event.type === 'avit_batch_error')
          resolve(seen);
      });
      socket.send(
        JSON.stringify({
          action: 'run_avit_batch',
          avits: 'SCTASK14120565',
          provider: 'lmstudio',
          model: 'fixture',
        }),
      );
    });
    socket.close();
    assert.deepEqual(
      calls.filter(args => args[1] === 'resolve').map(args => args[2]),
      [FP, TP],
      'each AVIT in the task is resolved',
    );
    const order = calls.map(args => args.slice(0, 2).join(' '));
    assert.ok(
      order.lastIndexOf('avit resolve') < order.indexOf('sctask close'),
      'the task is closed after its AVITs',
    );
    const done = events.filter(event => event.type === 'sctask_item' && event.done).pop();
    assert.equal(done.stage, 'done');
    assert.match(done.detail, /Closed/);
  });
  const runBatch = async (avits, options = {}) => {
    const socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    const events = await new Promise(resolve => {
      const seen = [];
      socket.on('message', raw => {
        const event = JSON.parse(raw);
        seen.push(event);
        if (event.type === 'avit_batch_complete' || event.type === 'avit_batch_error')
          resolve(seen);
      });
      socket.send(
        JSON.stringify({
          action: 'run_avit_batch',
          avits,
          provider: 'lmstudio',
          model: 'fixture',
          ...options,
        }),
      );
    });
    socket.close();
    return events;
  };
  const setupRefinement = (t, scm = 'github') => {
    calls.length = 0;
    preparedReports.length = 0;
    preparedTargets.length = 0;
    tuningDrafts.length = 0;
    resolvedReports.length = 0;
    prScm = scm;
    prResult = {
      code: 0,
      stdout: JSON.stringify({
        status: 'created',
        url: 'https://git.example.com/contoso/svc/pull/42',
      }),
      stderr: '',
    };
    t.after(() => {
      prScm = '';
      prResult = null;
      preparationResults = [];
      tuningResults = [];
      modelReports = [];
      modelHook = null;
      checkoutOverride = {};
      calls.length = 0;
      preparedReports.length = 0;
      preparedTargets.length = 0;
      tuningDrafts.length = 0;
      resolvedReports.length = 0;
    });
  };
  const refine = (
    issue,
    prompt = `Inspect the caller and registered controls to resolve: ${issue}. Return the full report.`,
  ) => ({ status: 'refine', issues: [issue], prompt });
  const preparePatch = (issue, prompt) => ({ ...refine(issue, prompt), phase: 'patch' });
  const uncertain = () =>
    report(TP, 'TRUE POSITIVE') +
    '**Decision basis**: CONSERVATIVE DEFAULT\n**Blocking Evidence**: Caller control is not yet traced.\n';
  const missingFixtures = {
    status: 'refine',
    disposition: 'FALSE POSITIVE',
    reason: 'The tuned rule needs true-positive and false-positive fixtures',
  };
  const readyTuning = { status: 'ready', disposition: 'FALSE POSITIVE' };
  const ruleProposal = '**Tuned rule**:\n```yaml\nrules:\n  - id: rule.x.y.tuned\n```\n';
  const fixtureProposal =
    '**Tuned rule fixtures**:\n```yaml\n# ruleid: rule.x.y.tuned\nname: sample\n# ok: rule.x.y.tuned\nname: allowed-sample\n```\n';

  for (const scm of ['azure-devops', 'github'])
    it(`investigates ${scm} evidence and repairs a proposal before saving, resolving, and publishing once`, async t => {
      setupRefinement(t, scm);
      const firstModel = modelCalls.length;
      preparationResults = [
        refine('Trace caller control', 'Inspect caller app.yaml:2 and its registered controls.'),
        refine(
          'Read the deployment configuration',
          'Inspect the matching deployment configuration.',
        ),
        preparePatch(
          'Patch missing',
          'Provide one complete Proposed fix patch unified diff against this checkout.',
        ),
        preparePatch(
          'Patch does not apply',
          'Re-read the exact checkout and repair the unified diff context.',
        ),
        { status: 'ready', issues: [], prompt: '' },
      ];
      modelReports = [
        uncertain(),
        uncertain(),
        report(TP, 'TRUE POSITIVE') + 'Confirmed caller evidence.\n',
        report(TP, 'TRUE POSITIVE') + 'Draft patch needs repair.\n',
        report(TP, 'TRUE POSITIVE') +
          '**Exploit path**: Final inspected proof.\n**Proposed fix patch**:\n```diff\nvalidated fixture diff\n```\n',
      ];
      modelHook = () =>
        assert.equal(
          calls.some(args => args[1] === 'resolve' || args[1] === 'fix-pr'),
          false,
          'all investigation occurs before tracker or PR writes',
        );
      const events = await runBatch(TP, { provider: 'codex', model: 'selected-review-model' });
      const reviews = modelCalls.slice(firstModel);
      assert.equal(reviews.length, 5);
      assert.match(
        reviews[0].userMessage,
        /TRUE POSITIVE when the inspected evidence establishes the vulnerability/,
      );
      assert.match(
        reviews[0].userMessage,
        /Wait for Threatlint to explicitly request a unified diff/,
      );
      assert.match(reviews[1].userMessage, /Inspect caller app.yaml:2 and its registered controls/);
      assert.match(reviews[2].userMessage, /Inspect the matching deployment configuration/);
      assert.ok(
        reviews
          .slice(0, 3)
          .every(review => !review.userMessage.includes('Provide one complete Proposed fix patch')),
      );
      assert.match(reviews[3].userMessage, /Provide one complete Proposed fix patch unified diff/);
      assert.match(reviews[4].userMessage, /repair the unified diff context/);
      assert.ok(
        reviews.every(
          args =>
            args.repoPath === reviews[0].repoPath &&
            args.purpose === 'review' &&
            args.agentId === 'appsec-findings-reviewer',
        ),
      );
      assert.ok(
        reviews.every(args => args.provider === 'codex' && args.model === 'selected-review-model'),
      );
      assert.equal(preparedReports.length, 5);
      assert.match(preparedReports[0], /CONSERVATIVE DEFAULT/);
      assert.equal(resolvedReports.length, 1);
      assert.match(resolvedReports[0], /Final inspected proof/);
      assert.doesNotMatch(resolvedReports[0], /CONSERVATIVE DEFAULT/);
      const commands = calls
        .filter(args => ['prepare-fix', 'resolve', 'fix-pr'].includes(args[1]))
        .map(args => args[1]);
      assert.deepEqual(commands, [...Array(5).fill('prepare-fix'), 'resolve', 'fix-pr']);
      assert.deepEqual(
        events.filter(event => event.attempt).map(({ phase, attempt }) => [phase, attempt]),
        [
          ['evidence', 1],
          ['evidence', 2],
          ['patch', 1],
          ['patch', 2],
        ],
      );
      const final = events.find(event => event.avit === TP && event.done);
      assert.equal(final.stage, 'done');
      assert.equal(final.outcome.pullRequest.status, 'created');
      assert.ok(
        !fs.existsSync(reviews[0].repoPath),
        'temporary source and intermediate reports are deleted',
      );
    });

  it('retains honest evidence gaps after bounded investigation and reports blocked remediation without publishing', async t => {
    setupRefinement(t);
    const firstModel = modelCalls.length;
    const blocked = { ...refine('Deployment configuration is unavailable'), unverified: true };
    preparationResults = [blocked, blocked, blocked];
    modelReports = [uncertain(), uncertain(), uncertain()];
    const events = await runBatch(TP);
    const final = events.find(event => event.avit === TP && event.done);
    assert.equal(modelCalls.length - firstModel, 3);
    assert.equal(resolvedReports.length, 1);
    assert.match(resolvedReports[0], /CONSERVATIVE DEFAULT/);
    assert.equal(final.stage, 'info');
    assert.equal(final.result, 'noted');
    assert.equal(final.outcome.attached, true);
    assert.equal(final.outcome.leftOpen, true);
    assert.deepEqual(final.outcome.pullRequest, {
      status: 'blocked',
      reason: 'Deployment configuration is unavailable',
    });
    assert.match(
      final.detail,
      /Fix PR blocked pending evidence.*Deployment configuration is unavailable/,
    );
    assert.equal(
      calls.some(args => args[1] === 'fix-pr'),
      false,
    );
    assert.equal(calls.find(args => args[1] === 'resolve').includes('--keep-checkout'), false);
  });

  it('ends a confirmed true positive whose fix stays invalid after the patch attempts with the fix-not-prepared warning', async t => {
    setupRefinement(t);
    const firstModel = modelCalls.length;
    const blocked = preparePatch('Patch does not apply');
    preparationResults = [blocked, blocked, blocked];
    const events = await runBatch(TP);
    const final = events.find(event => event.avit === TP && event.done);
    assert.equal(modelCalls.length - firstModel, 3);
    // ServiceNow already holds the report and the open AVIT, so only the automatic fix is missing: a warning.
    assert.equal(final.stage, 'fix-not-prepared');
    assert.equal(final.result, 'noted');
    assert.equal(final.outcome.attached, true);
    assert.equal(final.outcome.leftOpen, true);
    assert.deepEqual(final.outcome.pullRequest, {
      status: 'blocked',
      reason: 'Patch does not apply',
    });
    assert.equal(
      calls.some(args => args[1] === 'fix-pr'),
      false,
    );
  });

  it('passes the Secrets kind to prepare-fix and ends a skipped Secrets fix as done with a note, never an error', async t => {
    setupRefinement(t, 'azure-devops');
    checkoutOverride = { kind: 'secrets' };
    const firstModel = modelCalls.length;
    // A skipped preparation shaped like the one assess_review returns for a Secrets true positive: no patch phase.
    const reason =
      'A confirmed Secrets finding is remediated by revoking and rotating the credential; no automatic fix PR is prepared';
    preparationResults = [{ status: 'skipped', issues: [reason], prompt: '' }];
    const events = await runBatch(TP);
    const final = events.find(event => event.avit === TP && event.done);
    assert.equal(preparedTargets.length, 1);
    assert.equal(preparedTargets[0].kind, 'secrets');
    assert.equal(modelCalls.length - firstModel, 1, 'no patch follow-ups');
    assert.equal(
      events.some(event => event.avit === TP && event.phase === 'patch'),
      false,
    );
    assert.equal(final.stage, 'done');
    assert.equal(final.result, 'noted');
    assert.deepEqual(final.outcome.pullRequest, { status: 'skipped', reason });
    assert.equal(
      calls.some(args => args[1] === 'fix-pr'),
      false,
    );
    assert.equal(calls.find(args => args[1] === 'resolve').includes('--keep-checkout'), false);
  });

  it('asks a Secrets review for rotation, never fix code, and redacts a credential quoted only in the AVIT evidence', async t => {
    setupRefinement(t, 'azure-devops');
    checkoutOverride = { kind: 'secrets' };
    // Synthetic, assembled at run time: the scanner snippet in the AVIT is the only file that names it.
    const evidenceOnly = ['Fake-', 'ev1dence-', 'secret'].join('');
    avitMarkdown = `## ${TP}\n\nScanner snippet: client_secret: ${evidenceOnly}\n`;
    t.after(() => {
      avitMarkdown = null;
    });
    preparationResults = [{ status: 'skipped', issues: ['Rotation remediates it'], prompt: '' }];
    modelReports = [
      report(TP, 'TRUE POSITIVE') +
        `**Proposed Fix**: stop committing client_secret: ${evidenceOnly}\n`,
    ];
    const firstModel = modelCalls.length;
    await runBatch(TP);
    const { userMessage } = modelCalls[firstModel];
    assert.ok(userMessage.includes(SECRETS_REMEDIATION), 'the Secrets guidance asks for rotation');
    assert.doesNotMatch(
      userMessage,
      /Wait for Threatlint to explicitly request a unified diff|fenced before\/after code blocks/,
    );
    assert.equal(preparedReports.length, 1);
    assert.equal(resolvedReports.length, 1);
    for (const draft of [...preparedReports, ...resolvedReports]) {
      assert.ok(!draft.includes(evidenceOnly), 'the evidence-only credential is redacted');
      assert.ok(draft.includes('client_secret: [REDACTED]'));
    }
  });

  it('allows evidence investigation to prove a false positive and follows the normal closure and tuning path', async t => {
    setupRefinement(t);
    preparationResults = [
      refine('Inspect the actual control'),
      {
        status: 'skipped',
        issues: [],
        prompt: '',
        reason: 'False positives need no source-fix PR',
      },
    ];
    modelReports = [uncertain(), report(TP, 'FALSE POSITIVE')];
    const events = await runBatch(TP);
    const final = events.find(event => event.avit === TP && event.done);
    assert.equal(final.stage, 'done');
    assert.equal(final.disposition, 'FALSE POSITIVE');
    assert.equal(final.outcome.closed, true);
    assert.equal(final.outcome.tuned, true);
    assert.match(resolvedReports[0], /Disposition\*\*: FALSE POSITIVE/);
    assert.equal(
      calls.some(args => args[1] === 'fix-pr'),
      false,
    );
  });

  it('repairs missing FP fixtures with the selected reviewer and proves the exact final report before writing', async t => {
    setupRefinement(t, 'azure-devops');
    checkoutOverride = { code_security: true, rule: 'rule.x.y' };
    const firstModel = modelCalls.length;
    preparationResults = [refine('Inspect the actual control'), { status: 'skipped', issues: [] }];
    tuningResults = [missingFixtures, readyTuning];
    const disproved = report(TP, 'FALSE POSITIVE') + ruleProposal;
    modelReports = [uncertain(), disproved, disproved + fixtureProposal];
    modelHook = () =>
      assert.equal(
        calls.some(args => args[1] === 'resolve'),
        false,
        'no writeback during proof or repair',
      );

    const events = await runBatch(TP, { provider: 'codex', model: 'selected-review-model' });
    const reviews = modelCalls.slice(firstModel);
    assert.equal(reviews.length, 3);
    assert.ok(
      reviews.every(
        review =>
          review.provider === 'codex' &&
          review.model === 'selected-review-model' &&
          review.purpose === 'review',
      ),
    );
    assert.match(reviews[2].userMessage, /needs true-positive and false-positive fixtures/);
    assert.match(
      reviews[2].userMessage,
      /Preserve its FALSE POSITIVE disposition, source evidence, and Verified Safe Behavior/,
    );
    assert.ok(!reviews[2].userMessage.includes(SECRET));
    const source = calls.find(args => args[1] === 'rule-base');
    assert.equal(source[source.indexOf('--project') + 1], 'contoso/project/svc');
    const commands = calls
      .filter(args => ['prepare-fix', 'prepare-tuning', 'resolve'].includes(args[1]))
      .map(args => args[1]);
    assert.deepEqual(commands, [
      'prepare-fix',
      'prepare-fix',
      'prepare-tuning',
      'prepare-tuning',
      'resolve',
    ]);
    assert.ok(
      calls
        .filter(args => args[1] === 'prepare-tuning')
        .every(args => args.includes('--rule-base')),
    );
    assert.doesNotMatch(tuningDrafts[0], /Tuned rule fixtures/);
    assert.match(tuningDrafts[1], /# ok: rule\.x\.y\.tuned/);
    assert.deepEqual(resolvedReports, [tuningDrafts[1]]);
    assert.equal(events.find(event => event.done && event.avit === TP).outcome.tuned, true);
    assert.deepEqual(
      events.filter(event => event.attempt).map(({ phase, attempt }) => [phase, attempt]),
      [
        ['evidence', 1],
        ['tuning', 1],
      ],
    );
  });

  for (const failure of [
    'missing fixtures',
    'provider unavailable',
    'changed disposition',
    'deleted branch',
  ])
    it(`reports the tracker outcome when tuning preflight encounters ${failure}`, async t => {
      setupRefinement(t, '');
      const firstModel = modelCalls.length;
      if (failure === 'missing fixtures')
        tuningResults = [missingFixtures, missingFixtures, missingFixtures];
      if (failure === 'provider unavailable') {
        tuningResults = [missingFixtures];
        modelReports = [report(FP, 'FALSE POSITIVE'), new Error('provider unavailable')];
      }
      if (failure === 'changed disposition') {
        tuningResults = [missingFixtures, { status: 'skipped', disposition: 'TRUE POSITIVE' }];
        modelReports = [report(FP, 'FALSE POSITIVE'), report(FP, 'TRUE POSITIVE')];
      }
      if (failure === 'deleted branch') {
        checkoutOverride = { branch: '', branch_deleted: 'previous' };
        tuningResults = [
          {
            status: 'blocked',
            disposition: 'FALSE POSITIVE',
            reason: 'The reviewed branch was deleted',
          },
        ];
      }
      const events = await runBatch(FP, { createFixPr: false });
      const final = events.find(event => event.done && event.avit === FP);
      assert.equal(
        modelCalls.length - firstModel,
        {
          'missing fixtures': 3,
          'provider unavailable': 2,
          'changed disposition': 2,
          'deleted branch': 1,
        }[failure],
      );
      if (['missing fixtures', 'provider unavailable'].includes(failure)) {
        assert.equal(final.stage, 'rule-not-tuned');
        assert.equal(final.result, 'closed');
        assert.ok(final.outcome.attached && final.outcome.closed && !final.outcome.tuned);
        assert.match(final.detail, /fixtures/);
        assert.equal(resolvedReports.length, 1);
        assert.ok(resolvedReports[0].startsWith(tuningDrafts[0]));
        assert.match(resolvedReports[0], /Rule tuning status.*Rule not tuned/);
        assert.ok(calls.find(args => args[1] === 'resolve').includes('--skip-rule-tuning'));
      } else if (failure === 'changed disposition') {
        // The repair re-examined the code and found a vulnerability: report it as a true positive and keep the AVIT open.
        assert.equal(final.disposition, 'TRUE POSITIVE');
        assert.notEqual(final.result, 'closed');
        assert.ok(final.outcome.attached && !final.outcome.closed);
        assert.equal(resolvedReports.length, 1);
        assert.match(resolvedReports[0], /\*\*Disposition\*\*: TRUE POSITIVE/);
        assert.match(
          resolvedReports[0],
          /\*\*Disposition history\*\*: The first review proposed FALSE POSITIVE/,
        );
        assert.doesNotMatch(resolvedReports[0], /Rule not tuned/);
        assert.ok(
          events.some(event =>
            /found a TRUE POSITIVE; continuing as a true positive/.test(event.detail || ''),
          ),
        );
      } else {
        assert.equal(final.stage, 'blocked');
        assert.equal(
          calls.some(args => args[1] === 'resolve'),
          false,
        );
      }
    });

  it('refuses to write anything when a later revision flips an overturned true positive back to false positive', async t => {
    setupRefinement(t, 'azure-devops');
    tuningResults = [missingFixtures];
    preparationResults = [{ status: 'skipped', issues: [] }, refine('Inspect the actual control')];
    modelReports = [
      report(FP, 'FALSE POSITIVE'),
      report(FP, 'TRUE POSITIVE'),
      report(FP, 'FALSE POSITIVE'),
    ];
    const events = await runBatch(FP, {});
    const final = events.find(event => event.done && event.avit === FP);
    assert.equal(final.stage, 'error');
    assert.match(final.detail, /The reviews disagree/);
    assert.equal(
      calls.some(args => args[1] === 'resolve'),
      false,
    );
  });

  it('closes an evidence-backed FP without tuning and logs the follow-up when the first tuning check cannot run', async t => {
    setupRefinement(t, '');
    tuningResults = [{ code: 1, stdout: '', stderr: 'ERROR: Semgrep CLI crashed' }];
    const events = await runBatch(FP, { createFixPr: false });
    const final = events.find(event => event.done && event.avit === FP);
    assert.notEqual(final.stage, 'error', 'a tuning problem never fails the review');
    assert.equal(final.stage, 'rule-not-tuned');
    assert.ok(final.outcome.attached && final.outcome.closed);
    const resolve = calls.find(args => args[1] === 'resolve');
    assert.ok(resolve.includes('--skip-rule-tuning'));
    assert.match(
      resolve[resolve.indexOf('--tuning-reason') + 1],
      /Semgrep could not validate the proposal/,
    );
    assert.match(resolvedReports[0], /Rule tuning status.*Rule not tuned/);
  });

  it('finishes a closed FP as a logged Semgrep follow-up, not an error, when the scanner step is uncertain', async t => {
    setupRefinement(t, '');
    resolveResult = {
      code: 5,
      stdout:
        '  ✓ Attached x.docx\n  ✓ Closed as false positive\n  ! Semgrep follow-up needed (logged for repair later): Policy readback failed\n',
      stderr: '',
    };
    t.after(() => {
      resolveResult = null;
    });
    tuningResults = [
      { status: 'blocked', disposition: 'FALSE POSITIVE', reason: 'Rule source unavailable' },
    ];
    const events = await runBatch(FP, { createFixPr: false });
    const final = events.find(event => event.done && event.avit === FP);
    assert.notEqual(final.stage, 'error');
    assert.ok(final.outcome.attached && final.outcome.closed);
    assert.match(
      final.detail,
      /Rule source unavailable|Semgrep follow-up logged for repair later: Policy readback failed/,
    );
  });

  it('retries a stalled review once and completes the AVIT', async t => {
    setupRefinement(t, '');
    const firstModel = modelCalls.length;
    modelReports = [
      new Error(
        'Claude Code stalled: no output for 15 minutes, so the run was stopped (often API rate limiting or overload).',
      ),
      report(FP, 'FALSE POSITIVE'),
    ];
    const events = await runBatch(FP, { createFixPr: false });
    const final = events.find(event => event.done && event.avit === FP);
    assert.equal(modelCalls.length - firstModel, 2, 'one retry after the stall');
    assert.notEqual(final.stage, 'error');
    assert.ok(final.outcome.attached && final.outcome.closed);
    assert.ok(
      events.some(event =>
        /Claude Code stalled.*Retrying the review once\./.test(event.detail || ''),
      ),
    );
  });

  it('does not retry a review that failed for another reason', async t => {
    setupRefinement(t, '');
    const firstModel = modelCalls.length;
    modelReports = [new Error('Claude Code run failed: Credit balance is too low.')];
    const events = await runBatch(FP, { createFixPr: false });
    assert.equal(modelCalls.length - firstModel, 1);
    assert.equal(events.find(event => event.done && event.avit === FP).stage, 'error');
  });

  it('attaches and closes an evidence-backed FP when the Semgrep token is missing', async t => {
    setupRefinement(t, '');
    semgrepTokenMissing = true;
    t.after(() => {
      semgrepTokenMissing = false;
    });
    tuningResults = [
      { status: 'blocked', disposition: 'FALSE POSITIVE', reason: 'Rule source unavailable' },
    ];
    resolveResult = {
      code: 0,
      stdout: '  ✓ Attached report.docx\n  ✓ Closed as false positive\n',
      stderr: '',
    };
    t.after(() => {
      resolveResult = null;
    });
    const events = await runBatch(FP, { createFixPr: false });
    const final = events.find(event => event.avit === FP && event.done);
    assert.equal(final.stage, 'rule-not-tuned');
    assert.equal(final.result, 'closed');
    assert.match(final.detail, /token/);
    assert.ok(calls.find(args => args[1] === 'resolve').includes('--skip-semgrep'));
  });

  it('preserves completed ServiceNow and rule actions when the CLI blocks finding triage', async t => {
    setupRefinement(t, '');
    const reason =
      'Semgrep triage blocked: another finding shares the fingerprint. No Semgrep triage write was sent.';
    resolveResult = {
      code: 3,
      stdout:
        '  ✓ Attached report.docx\n  ✓ Closed as false positive\n  ✓ Rule tuning verified: fixture.tuned\n',
      stderr: `BLOCKED: ${reason}\n`,
    };
    t.after(() => {
      resolveResult = null;
    });
    const events = await runBatch(FP, { createFixPr: false });
    const final = events.find(event => event.avit === FP && event.done);
    assert.equal(final.stage, 'triage-not-applied');
    assert.equal(final.result, 'closed');
    assert.equal(final.detail, reason);
    assert.ok(final.outcome.attached && final.outcome.closed && final.outcome.tuned);
    assert.deepEqual(
      events.filter(event => event.action).map(event => event.action),
      ['attached', 'closed', 'tuned'],
    );
  });

  it('shows one tuning warning for a closed FP and retains the separate fingerprint decision', async t => {
    setupRefinement(t, '');
    const reason = 'The project policy changed during validation.';
    const triage = 'Semgrep triage blocked: 5 peers outside the requested write.';
    resolveResult = {
      code: 4,
      stdout: `  ✓ Attached report.docx\n  ✓ Closed as false positive\n  ✓ Published org-private rule x.tuned\n  ! ${triage}\n  ! Rule not tuned: ${reason}\n`,
      stderr: '',
    };
    t.after(() => {
      resolveResult = null;
    });
    const events = await runBatch(FP, { createFixPr: false });
    const final = events.find(event => event.avit === FP && event.done);
    assert.equal(final.stage, 'rule-not-tuned');
    assert.equal(final.result, 'closed');
    assert.equal(final.detail, reason);
    assert.equal(final.outcome.triageReason, triage);
    assert.equal(final.outcome.tuned, false);
    assert.equal(events.filter(event => event.detail?.includes(reason)).length, 1);
    assert.ok(!events.some(event => event.action === 'tuned'));
  });

  for (const target of [{ kind: 'sca' }, { code_security: false }])
    it(`does not require rule tuning for ${target.kind || 'non-CodeSecurity'} FPs`, async t => {
      setupRefinement(t, '');
      checkoutOverride = target;
      omitTuning = true;
      t.after(() => {
        omitTuning = false;
      });
      const events = await runBatch(FP, { createFixPr: false });
      assert.equal(
        calls.some(args => args[1] === 'prepare-tuning'),
        false,
      );
      const final = events.find(event => event.done && event.avit === FP);
      assert.equal(final.stage, 'done');
      assert.equal(final.outcome.closed, true);
    });

  for (const followup of [false, true])
    for (const label of ['- **Verified Safe Behavior**:', '- **Verified Safe Behavior:**']) {
      it(`preserves canonical FP proof through ${followup ? 'evidence follow-up' : 'initial review'} with ${label}`, async t => {
        setupRefinement(t);
        const firstModel = modelCalls.length;
        const disproved =
          `# Finding Review: synthetic fixture\n\nThe reported value is a FALSE POSITIVE; no source-fix patch is warranted.\n\n` +
          `#### [FR-001] — Synthetic expected value\n**Original finding**: ${TP}; fixture.rule; scanner; app.yaml:2\n` +
          `**Disposition**: FALSE POSITIVE\n**Confidence**: CONFIRMED\n##### Evidence\n\n` +
          `| Stage | Inspected evidence |\n|---|---|\n| Test setup | app.yaml:2 — synthetic fixture data used only by a mocked client. |\n\n` +
          `${label} The expected value is fixture data in a mocked assertion and never reaches a real client.\n` +
          `- **Proposed Tuning**: Preserve live-client detections while excluding the proven fixture expression.\n`;
        const fpReady = {
          status: 'skipped',
          issues: [],
          prompt: '',
          reason: 'False positives use scanner-tuning validation',
        };
        preparationResults = followup ? [refine('Inspect the actual control'), fpReady] : [fpReady];
        modelReports = followup ? [uncertain(), disproved] : [disproved];

        const events = await runBatch(TP);
        const final = events.find(event => event.avit === TP && event.done);
        assert.equal(modelCalls.length - firstModel, followup ? 2 : 1);
        assert.match(preparedReports.at(-1), /Disposition\*\*: FALSE POSITIVE/);
        assert.doesNotMatch(preparedReports.at(-1), /CONSERVATIVE DEFAULT/);
        assert.equal(resolvedReports.length, 1);
        assert.match(resolvedReports[0], /Disposition\*\*: FALSE POSITIVE/);
        assert.doesNotMatch(resolvedReports[0], /CONSERVATIVE DEFAULT/);
        assert.equal(final.stage, 'done');
        assert.equal(final.disposition, 'FALSE POSITIVE');
        assert.equal(final.outcome.closed, true);
        assert.equal(final.outcome.tuned, true);
        assert.equal(
          events.some(event => event.stage === 'error'),
          false,
        );
        assert.equal(
          calls.some(args => args[1] === 'fix-pr'),
          false,
        );
      });
    }

  for (const failure of ['assessment', 'model'])
    it(`stops before tracker writes if ${failure} fails during evidence investigation`, async t => {
      setupRefinement(t);
      if (failure === 'assessment')
        preparationResults = [
          { code: 1, stdout: '', stderr: 'ERROR: Synthetic assessment failure' },
        ];
      else {
        preparationResults = [refine('Inspect caller')];
        modelReports = [uncertain(), new Error('Synthetic follow-up model failure')];
      }
      const events = await runBatch(TP);
      const final = events.find(event => event.avit === TP && event.done);
      assert.equal(final.stage, 'error');
      assert.match(final.detail, /Synthetic/);
      assert.equal(
        calls.some(args => ['resolve', 'fix-pr'].includes(args[1])),
        false,
      );
      const checkout = calls.find(args => args[1] === 'checkout');
      assert.ok(!fs.existsSync(checkout[checkout.indexOf('--dir') + 1]));
    });

  it('cancels a follow-up investigation before saving or writing tracker state', async t => {
    setupRefinement(t);
    preparationResults = [refine('Inspect caller')];
    modelReports = [uncertain(), report(TP, 'TRUE POSITIVE')];
    let reviews = 0;
    modelHook = async () => {
      if (++reviews !== 2) return;
      const stop = await open();
      stop.send(JSON.stringify({ action: 'avit_batch_cancel' }));
      await waitFor(stop, event => event.type === 'avit_batch_cancel_ack');
      stop.close();
    };
    const events = await runBatch(TP);
    assert.equal(events.find(event => event.avit === TP && event.done).stage, 'cancelled');
    assert.equal(
      calls.some(args => ['resolve', 'fix-pr'].includes(args[1])),
      false,
    );
    assert.equal(events.at(-1).cancelled, true);
  });

  it('reports an already closed AVIT as informational with a direct ServiceNow record link', async () => {
    const information =
      'AVIT is already closed in ServiceNow; work note added and report attached.';
    const sysId = 'c'.repeat(32);
    resolveResult = {
      code: 0,
      stdout: `  ✓ Attached x.docx\n  INFO: ${information}\n`,
      stderr: '',
    };
    avitMarkdown = `## ${TP}\n\n### AVIT fields\n\n| sys_id | ${sysId} |\n\n### Referenced records\n\n| sys_id | ${'d'.repeat(32)} |\n`;
    try {
      const events = await runBatch(TP, {
        servicenow: { instance: 'https://example.service-now.com' },
      });
      const final = events.find(event => event.avit === TP && event.done);
      assert.equal(final.stage, 'info');
      assert.equal(final.result, 'noted');
      assert.equal(final.detail, information);
      assert.equal(final.outcome.information, information);
      assert.equal(final.outcome.attached, true);
      assert.equal(final.outcome.leftOpen, false);
      assert.equal(final.outcome.closed, false, 'the review did not close the record');
      assert.equal(
        new URL(final.url).searchParams.get('uri'),
        `sn_vul_app_vulnerable_item.do?sys_id=${sysId}`,
      );
      const fetching = events.find(event => event.avit === TP && event.stage === 'fetching');
      assert.equal(
        new URL(fetching.url).searchParams.get('uri'),
        `sn_vul_app_vulnerable_item.do?sysparm_query=number=${TP}`,
      );
      assert.ok(
        !events.some(
          event =>
            event.avit === TP && (event.stage === 'error' || /left open/i.test(event.detail || '')),
        ),
      );
    } finally {
      resolveResult = null;
      avitMarkdown = null;
    }
  });
  it('retains actual resolve failures even when stdout also contains an informational notice', async () => {
    resolveResult = {
      code: 1,
      stdout:
        '  ✓ Attached x.docx\n  INFO: AVIT is already closed in ServiceNow; work note added and report attached.\n',
      stderr: 'ERROR: ServiceNow denied the update\n',
    };
    try {
      const events = await runBatch(TP);
      const final = events.find(event => event.avit === TP && event.done);
      assert.equal(final.stage, 'error');
      assert.equal(final.result, 'error');
      assert.equal(final.detail, 'ServiceNow denied the update');
      assert.equal(final.outcome.leftOpen, false);
    } finally {
      resolveResult = null;
    }
  });
  it('expands several SCTASKs, deduplicates their AVITs, closes each after its own AVITs, and survives a failing task', async () => {
    calls.length = 0;
    const A = 'SCTASK1000001',
      B = 'SCTASK1000002',
      BAD = 'SCTASK1000003';
    Object.assign(taskAvits, { [A]: [FP], [B]: [FP, TP], [BAD]: null });
    const events = await runBatch(`${A}, ${BAD}; ${B}\n${TP}`);
    const order = calls
      .filter(args => args[0] === 'sctask' || args[1] === 'resolve')
      .map(args => `${args[1]} ${args[2]}`);
    assert.deepEqual(order.slice(0, 3), [`avits ${A}`, `avits ${BAD}`, `avits ${B}`]);
    for (const avit of [FP, TP])
      assert.equal(
        order.filter(item => item === `resolve ${avit}`).length,
        1,
        'shared AVITs are reviewed once',
      );
    assert.ok(
      order.indexOf(`close ${A}`) > order.indexOf(`resolve ${FP}`),
      'the first task waits for its AVIT',
    );
    assert.ok(
      order.indexOf(`close ${B}`) >
        Math.max(order.indexOf(`resolve ${FP}`), order.indexOf(`resolve ${TP}`)),
      'the shared task waits for both AVITs',
    );
    for (const task of [A, B])
      assert.equal(order.filter(item => item === `close ${task}`).length, 1);
    const start = events.find(event => event.type === 'avit_batch_start');
    assert.deepEqual(start.avits, [FP, TP]);
    assert.deepEqual(start.sctasks, [A, B]);
    assert.equal(start.truncated, null);
    const final = Object.fromEntries(
      events
        .filter(event => event.type === 'sctask_item' && event.done)
        .map(event => [event.sctask, event]),
    );
    assert.equal(final[BAD].stage, 'error');
    assert.match(final[BAD].detail, /not found/);
    assert.equal(final[BAD].result, 'error');
    assert.equal(final[A].result, 'closed');
    assert.equal(final[B].result, 'closed');
    assert.deepEqual(
      events.find(event => event.sctask === B && event.avits).shared,
      [FP],
      'the AVIT shared with an earlier task is reported as reviewed once',
    );
    assert.ok(
      events
        .filter(event => event.type !== 'avit_run_created')
        .every(event => typeof event.at === 'string' && !Number.isNaN(Date.parse(event.at))),
      'every run event is timestamped (the start acknowledgement is a reply, not a run event)',
    );
    assert.ok(
      events.every(event => event.runId === events[0].runId),
      'every event names its review set',
    );
    const fp = events
      // Waiting for the shared update lane depends on timing, so it is not part of the pinned sequence.
      .filter(
        event =>
          event.avit === FP &&
          !event.tool &&
          !event.detail?.startsWith('Waiting for another service update'),
      )
      .map(event => event.action || event.stage);
    assert.deepEqual(
      fp,
      [
        'fetching',
        'checkout',
        'triage',
        'reported',
        'resolving',
        'attached',
        'closed',
        'semgrep-ignored',
        'tuned',
        'done',
      ],
      'each step and ServiceNow action is its own event',
    );
    assert.equal(
      events
        .filter(event => event.type === 'avit_item' && event.done)
        .find(event => event.avit === TP).result,
      'noted',
    );
    for (const key of Object.keys(taskAvits)) delete taskAvits[key];
  });
  it('reports partial completion when an eligible FP closes without tuning', async () => {
    omitTuning = true;
    try {
      const events = await runBatch(FP);
      const result = events.find(event => event.avit === FP && event.done);
      assert.equal(result.stage, 'rule-not-tuned');
      assert.equal(result.result, 'closed');
      assert.equal(result.outcome.closed, true);
      assert.equal(result.outcome.tuned, false);
      assert.match(result.detail, /did not confirm that tuning was applied/);
    } finally {
      omitTuning = false;
    }
  });
  it('reviews every AVIT with no batch limit', async () => {
    calls.length = 0;
    const many = Array.from({ length: 52 }, (_, index) => `AVIT${String(9000000 + index)}`);
    taskAvits.SCTASK2000001 = many;
    const events = await runBatch(`${FP} SCTASK2000001`);
    const start = events.find(event => event.type === 'avit_batch_start');
    assert.equal(start.avits.length, 53);
    assert.equal(start.truncated, null);
    assert.ok(
      !events.some(event => event.type === 'avit_item' && event.stage === 'skipped'),
      'nothing is skipped for size',
    );
    assert.equal(calls.filter(args => args[1] === 'fetch').length, 53, 'all 53 are reviewed');
    assert.doesNotMatch(events.find(event => event.sctask && event.avits).detail, /limit/);
    delete taskAvits.SCTASK2000001;
  });

  const open = async () => {
    const socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
    socket.seen = [];
    socket.on('message', raw => socket.seen.push(JSON.parse(raw)));
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    return socket;
  };
  const waitFor = (socket, test) =>
    new Promise(resolve => {
      const found = socket.seen.find(test);
      if (found) {
        resolve(found);
        return;
      }
      const listener = raw => {
        const event = JSON.parse(raw);
        if (test(event)) {
          socket.off('message', listener);
          resolve(event);
        }
      };
      socket.on('message', listener);
    });

  it('keeps a run going when its page closes and replays it to the next page', async () => {
    holdSlowFetch();
    const first = await open();
    first.send(
      JSON.stringify({
        action: 'run_avit_batch',
        avits: `${SLOW} ${FP}`,
        modelLabel: 'Fixture model',
        provider: 'lmstudio',
        model: 'fixture',
        servicenow: { clientSecret: 'never-replayed-secret' },
      }),
    );
    const announced = await waitFor(first, event => event.type === 'fp_run_start');
    assert.deepEqual(announced.avits, [SLOW, FP]);
    assert.equal(announced.model, 'Fixture model');
    await waitFor(first, event => event.avit === SLOW && event.stage === 'fetching');
    first.close(); // the user leaves the page mid-review
    await new Promise(resolve => setTimeout(resolve, 50));

    const second = await open();
    second.send(JSON.stringify({ action: 'avit_batch_attach' }));
    const replay = await waitFor(second, event => event.type === 'avit_batch_replay');
    assert.equal(replay.active, true, 'the run is still going after its page closed');
    assert.equal(replay.runId, announced.runId);
    assert.equal(replay.events[0].type, 'fp_run_start');
    assert.ok(
      replay.events.some(event => event.avit === SLOW && event.stage === 'fetching'),
      'history before the page closed is replayed',
    );
    assert.ok(
      !JSON.stringify(replay).includes('never-replayed-secret'),
      'credentials from the start message are never recorded',
    );
    gate.release();
    const complete = await waitFor(second, event => event.type === 'avit_batch_complete');
    assert.equal(complete.cancelled, false, 'closing the page did not cancel the run');
    assert.ok(
      [...replay.events, ...second.seen].some(event => event.avit === FP && event.done),
      'parallel outcomes appear either in replay or as live events',
    );

    second.send(JSON.stringify({ action: 'avit_batch_attach' }));
    const later = await waitFor(
      second,
      event => event.type === 'avit_batch_replay' && !event.active,
    );
    assert.equal(
      later.events.at(-1).type,
      'avit_batch_complete',
      'a finished run stays available to show its outcome',
    );
    second.close();
  });

  it('runs review sets side by side, and any page stops one by its id without touching the other', async () => {
    holdSlowFetch();
    const a = await open(),
      b = await open();
    const start = (socket, avits, requestId, extra = {}) =>
      socket.send(
        JSON.stringify({
          action: 'run_avit_batch',
          avits,
          requestId,
          provider: 'lmstudio',
          model: 'fixture',
          ...extra,
        }),
      );
    start(a, `${SLOW} ${FP}`, 'first-set', { execution: { maxConcurrency: 1 } });
    const first = await waitFor(a, event => event.type === 'avit_run_created');
    assert.equal(first.requestId, 'first-set');
    await waitFor(a, event => event.avit === SLOW && event.stage === 'fetching');
    start(b, TP, 'second-set');
    const second = await waitFor(b, event => event.type === 'avit_run_created');
    assert.equal(second.requestId, 'second-set');
    assert.notEqual(second.runId, first.runId);
    b.send(JSON.stringify({ action: 'avit_batch_cancel' }));
    assert.deepEqual(
      await waitFor(b, event => event.type === 'avit_batch_cancel_ack'),
      { type: 'avit_batch_cancel_ack', runId: null, accepted: false },
      'a Stop that names no set never guesses between two running sets',
    );
    const secondDone = await waitFor(b, event => event.type === 'avit_batch_complete');
    assert.equal(secondDone.cancelled, false, 'the second set finishes while the first runs');
    assert.equal(secondDone.runId, second.runId);
    assert.ok(
      b.seen.every(event => !event.avit || event.runId === second.runId),
      'a page that started one set follows only that set',
    );
    b.send(JSON.stringify({ action: 'avit_batch_cancel', runId: first.runId }));
    assert.deepEqual(
      await waitFor(b, event => event.type === 'avit_batch_cancel_ack' && event.runId),
      { type: 'avit_batch_cancel_ack', runId: first.runId, accepted: true },
    );
    gate.release();
    const complete = await waitFor(a, event => event.type === 'avit_batch_complete');
    assert.equal(complete.cancelled, true);
    assert.ok(
      a.seen.some(event => event.avit === FP && event.stage === 'cancelled'),
      'the remaining AVITs are reported cancelled',
    );
    b.send(JSON.stringify({ action: 'avit_run_dismiss', runId: first.runId }));
    assert.deepEqual(await waitFor(b, event => event.type === 'avit_run_dismiss_ack'), {
      type: 'avit_run_dismiss_ack',
      runId: first.runId,
      accepted: true,
    });
    b.send(JSON.stringify({ action: 'avit_batch_attach', runId: first.runId }));
    assert.deepEqual(await waitFor(b, event => event.type === 'avit_batch_replay'), {
      type: 'avit_batch_replay',
      runId: first.runId,
      active: false,
      events: [],
      missing: true,
    });
    a.close();
    b.close();
  });
  it('takes in 15,000 unique references and rejects more, naming the maximum', () => {
    const list = count =>
      Array.from({ length: count }, (_, i) => `AVIT${String(i + 1).padStart(15, '0')}`);
    assert.equal(parseBatchInput(list(15000).join('\n')).avits.length, 15000);
    assert.equal(parseBatchInput([...list(15000), ...list(15000)].join(' ')).avits.length, 15000);
    assert.throws(
      () => parseBatchInput(list(15001).join(',')),
      /Too many records: 15,001 unique numbers.*at most 15,000 can be taken in at once/,
    );
  });
  it('parses mixed AVIT/SCTASK/ISST lists and plans a deduplicated batch', () => {
    const parsed = parseBatchInput(
      ' sctask1000001, AVIT0000001;AVIT0000002\n\nSCTASK1000002\tavit0000001 SCTASK1000001 isst0012345 ',
    );
    assert.deepEqual(parsed.sctasks, ['SCTASK1000001', 'SCTASK1000002']);
    assert.deepEqual(parsed.issts, ['ISST0012345']);
    assert.deepEqual(parsed.avits, ['AVIT0000001', 'AVIT0000002']);
    assert.deepEqual(parsed.order, [
      'SCTASK1000001',
      'AVIT0000001',
      'AVIT0000002',
      'SCTASK1000002',
      'ISST0012345',
    ]);
    assert.throws(
      () => parseBatchInput('AVIT0000001, INC0001234'),
      /Not an AVIT, SCTASK, ISST, or RITM number: INC0001234/,
    );
    assert.throws(() => parseBatchInput(' ,; '), /at least one/);
    const withRitm = parseBatchInput('ritm0012345 AVIT0000001 RITM0012345 RITM0054321');
    assert.deepEqual(withRitm.ritms, ['RITM0012345', 'RITM0054321']);
    assert.deepEqual(withRitm.order, ['RITM0012345', 'AVIT0000001', 'RITM0054321']);
    assert.throws(
      () => parseBatchInput('RITM12345'),
      /Not an AVIT, SCTASK, ISST, or RITM number: RITM12345/,
    );
    // An ISST expands like a task: its AVITs join the plan in place and deduplicate against the rest.
    const withIsst = planBatch(
      ['ISST0012345', 'AVIT0000001'],
      { ISST0012345: ['AVIT0000001', 'AVIT0000005'] },
      5,
    );
    assert.deepEqual(withIsst.all, ['AVIT0000001', 'AVIT0000005']);
    assert.deepEqual(withIsst.shared, {});
    const plan = planBatch(
      parsed.order,
      {
        SCTASK1000001: ['AVIT0000009', 'AVIT0000001'],
        SCTASK1000002: ['AVIT0000002', 'AVIT0000008'],
      },
      3,
    );
    assert.deepEqual(plan.all, ['AVIT0000009', 'AVIT0000001', 'AVIT0000002', 'AVIT0000008']);
    assert.deepEqual(plan.shared, { SCTASK1000002: ['AVIT0000002'] });
    assert.deepEqual(plan.kept, ['AVIT0000009', 'AVIT0000001', 'AVIT0000002']);
    assert.deepEqual(plan.skipped, ['AVIT0000008']);
    assert.equal(terminalResult('done', { outcome: { closed: true } }), 'closed');
    assert.equal(terminalResult('done', { outcome: { leftOpen: true } }), 'noted');
    // The fix-PR warning counts with its ServiceNow outcome (left open), never as an error.
    assert.equal(
      terminalResult('fix-not-prepared', {
        disposition: 'TRUE POSITIVE',
        outcome: { attached: true, leftOpen: true, closed: false },
      }),
      'noted',
    );
    assert.equal(terminalResult('out-of-scope'), 'skipped');
    assert.equal(terminalResult('error'), 'error');
    assert.deepEqual(
      outcomeActions(
        { attached: true, closed: true, semgrep: ['✓ Rule tuning verified: x.tuned'] },
        'FALSE POSITIVE',
      ).map(item => item.kind),
      ['attached', 'closed', 'tuned'],
    );
  });
  it('refuses to start until every required credential is configured', async () => {
    adoMissing = true;
    const socket = new WebSocket(base.replace('http:', 'ws:'), { origin: base });
    await new Promise((resolve, reject) => {
      socket.once('open', resolve);
      socket.once('error', reject);
    });
    const event = await new Promise(resolve => {
      socket.on('message', raw => {
        const value = JSON.parse(raw);
        if (value.type === 'avit_batch_error' || value.type === 'avit_batch_start') resolve(value);
      });
      socket.send(
        JSON.stringify({
          action: 'run_avit_batch',
          avits: FP,
          provider: 'lmstudio',
          model: 'fixture',
        }),
      );
    });
    socket.close();
    adoMissing = false;
    assert.equal(event.type, 'avit_batch_error');
    assert.match(event.message, /Azure DevOps PAT \(threatlint ado login/);
  });
  it('redacts credential-like values from the flagged file and parses resolve output', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl-red-'));
    fs.writeFileSync(
      path.join(dir, 'f.yaml'),
      `KEY: ${SECRET}\npath: some/dir/with-digits-123456789\n`,
    );
    const { markdown, count } = redactSecrets(
      `value ${SECRET} and some/dir/with-digits-123456789`,
      dir,
      'f.yaml',
    );
    assert.equal(count, 1);
    assert.ok(!markdown.includes(SECRET));
    assert.ok(markdown.includes('some/dir/with-digits-123456789'));
    assert.deepEqual(
      resolveOutcome('  ✓ Attached a\n  ! ServiceNow kept state 3 / \n').closed,
      'state not applied',
    );
    const replaced = resolveOutcome(
      '  ✓ Removed 2 earlier Threatlint report files for AVIT0000001\n  ✓ Attached a.docx\n',
    );
    assert.equal(replaced.replaced, 2);
    assert.deepEqual(replaced.semgrep, []);
    assert.equal(
      outcomeActions(replaced, 'TRUE POSITIVE')[0].detail,
      'Replaced 2 earlier Threatlint report files; PDF report attached to the AVIT',
    );
    assert.equal(resolveOutcome('  ✓ Attached a.docx\n').replaced, 0);
  });
});
