'use strict';

/**
 * One AVIT review driven through createAvitBatch with a scripted Threatlint CLI, a stub model, a real
 * store and a real report writer whose PDF export is a stand-in. No process starts and nothing leaves
 * the temp folder. Each command can be replaced through `cli[command]`; a model reply can be a string,
 * an Error to throw, or a function of the provider arguments.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ID = 'AVIT0000001';
const OTHER = 'AVIT0000002';
const INSTANCE = 'https://fixture.service-now.com';
const PROFILE = 'fixture-profile';
const FP_RESOLVED = '  ✓ Attached report.pdf\n  ✓ Closed as false positive\n';
const TP_RESOLVED = '  ✓ Attached report.pdf\n  ✓ Work note added; AVIT left open\n';
const TUNED = '  ✓ Rule tuning verified: fixture.rule.tuned\n';

const report = (id, disposition, extra = '') =>
  `# Finding Review\n\n## [FR-001] Synthetic finding\n**Original finding**: ${id}; fixture.rule; Semgrep Code; src/app.js:3\n**Disposition**: ${disposition}\n**Severity**: LOW\n**Confidence**: CONFIRMED\n**Evidence**: src/app.js:3 reads a synthetic value.\n**Verified Safe Behavior**: The synthetic value never reaches a sink.\n**Proposed fix**: Validate the value.\n${extra}`;

const ok = value => ({
  code: 0,
  stdout: typeof value === 'string' ? value : JSON.stringify(value),
  stderr: '',
});

const option = (args, name) => args[args.indexOf(name) + 1];
const dispositionIn = file =>
  /\*\*Disposition\*\*: (FALSE POSITIVE|TRUE POSITIVE)/.exec(fs.readFileSync(file, 'utf8'))?.[1] ||
  'TRUE POSITIVE';

/** The process environment a fixture needs, restored by the caller's `after`. */
function isolateEnvironment(after) {
  const names = [
    'THREATLINT_HOME',
    'THREATLINT_SNOW_INSTANCE',
    'THREATLINT_SNOW_CLIENT_ID',
    'THREATLINT_SNOW_CLIENT_SECRET',
    'THREATLINT_BATCH_CONCURRENCY',
  ];
  const previous = Object.fromEntries(names.map(name => [name, process.env[name]]));
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-avit-review-home-'));
  process.env.THREATLINT_HOME = home;
  for (const name of names.slice(1)) delete process.env[name];
  after(() => {
    for (const name of names) {
      if (previous[name] === undefined) delete process.env[name];
      else process.env[name] = previous[name];
    }
    fs.rmSync(home, { recursive: true, force: true });
  });
}

function avitReviewFixture(t, options = {}) {
  const { createAvitBatch } = require('../../lib/avit-batch.cjs');
  const { createStore } = require('../../lib/store.cjs');
  const { createReportWriter } = require('../../lib/report-writer.cjs');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-avit-review-'));
  const store = createStore(directory);
  const reports = createReportWriter(store, {
    convertToPdf:
      options.convertToPdf ||
      (async (_md, pdf) => {
        fs.writeFileSync(pdf, 'Synthetic PDF');
      }),
  });
  const saved = [];
  const save = reports.save;
  reports.save = async (...args) => {
    if (options.saveError) throw options.saveError;
    const result = await save(...args);
    saved.push(result);
    if (options.afterSave) await options.afterSave(result);
    return result;
  };
  const target = {
    kind: 'sast',
    name: 'svc',
    organization: 'org',
    project: 'proj',
    branch: 'main',
    file_path: 'src/app.js',
    line: '3',
    rule: 'fixture.rule',
    ...options.target,
  };
  const calls = [],
    events = [],
    models = [],
    works = [],
    removals = [];
  const replies = [...(options.models || [])];
  const defaults = {
    setup: () => ok(options.setup || []),
    fetch: args => {
      fs.writeFileSync(option(args, '-o'), `## ${args[2]}\n\nSynthetic AVIT evidence.\n`);
      return ok('');
    },
    checkout: args => {
      const repo = option(args, '--dir');
      fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
      fs.writeFileSync(path.join(repo, 'src', 'app.js'), 'const value = read();\n');
      return ok(target);
    },
    'rule-base': args => {
      fs.writeFileSync(option(args, '-o'), 'rules:\n  - id: fixture.rule\n');
      return ok('');
    },
    'prepare-fix': () => ok({ status: 'ready', issues: [] }),
    'prepare-tuning': args =>
      ok({ status: 'ready', disposition: dispositionIn(option(args, '--report')) }),
    resolve: args =>
      ok(
        dispositionIn(option(args, '--report')) === 'FALSE POSITIVE'
          ? FP_RESOLVED + (args.includes('--skip-rule-tuning') ? '' : TUNED)
          : TP_RESOLVED,
      ),
    'fix-pr': () => ok({ status: 'created', url: 'https://github.com/org/svc/pull/1' }),
    'close-removed': () => ok('Closed\n'),
  };
  const context = { calls, events, models, works, removals, saved, store, reports, target };
  // A list answers one call each, in order, then the default answers.
  const scripted = Object.fromEntries(
    Object.entries(options.cli || {}).map(([name, value]) => [
      name,
      Array.isArray(value) ? [...value] : value,
    ]),
  );
  const threatlintCli = async (args, cliOptions = {}) => {
    const command = args[0] === 'setup' ? 'setup' : args[1];
    calls.push({ command, args, options: cliOptions });
    if (command === 'fetch') works.push(path.dirname(option(args, '-o')));
    let handler = scripted[command];
    if (Array.isArray(handler)) handler = handler.shift();
    handler ||= defaults[command];
    if (!handler) throw new Error(`Unexpected fixture command ${args.join(' ')}`);
    const result =
      typeof handler === 'function' ? await handler(args, cliOptions, context) : handler;
    if (result instanceof Error) throw result;
    return result === undefined ? defaults[command](args, cliOptions, context) : result;
  };
  const override = async args => {
    const id = /servicenow-(AVIT\d+)\.md/.exec(args.userMessage)[1];
    models.push({ id, userMessage: args.userMessage, repoPath: args.repoPath });
    if (options.onModel) await options.onModel(args, context);
    let reply = replies.length ? replies.shift() : undefined;
    if (typeof reply === 'function') reply = await reply(args, context);
    if (reply instanceof Error) throw reply;
    return reply ?? report(id, options.disposition || 'FALSE POSITIVE');
  };
  const batch = createAvitBatch({
    store,
    reports,
    override,
    // The Workbench's shared record claims and update lane, when a scenario holds them itself.
    claims: options.claims,
    updateLane: options.updateLane,
    // Whose work it is (work-scope.cjs), when a scenario switches that.
    work: options.work,
    integrations: {
      threatlintCli,
      // The Workbench's source-control hand-off for the set (scm-handoff.cjs), when a scenario gives one.
      ...(options.scmCredentials ? { scmCredentials: options.scmCredentials } : {}),
      semgrepVersion: async () => (options.semgrep === undefined ? '1.186.0' : options.semgrep),
      keepAwake: () => () => {},
      removeAvitTemporaryDirectory: async (work, removeOptions) => {
        removals.push(work);
        await fs.promises.rm(work, removeOptions);
      },
    },
  });
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  Object.assign(context, {
    batch,
    message: {
      provider: 'lmstudio',
      model: 'fixture',
      awsProfile: PROFILE,
      createFixPr: options.createFixPr ?? false,
      servicenow: {
        instance: INSTANCE,
        clientId: 'synthetic-client',
        clientSecret: 'synthetic-secret',
      },
    },
    async run(ids = [ID], extra = {}, controller = new AbortController()) {
      await batch.run(
        { ...context.message, avits: ids.join(' '), ...extra },
        event => {
          events.push(event);
          options.onEvent?.(event, context, controller);
        },
        controller,
      );
      return events;
    },
    final: (id = ID) =>
      events.find(event => event.type === 'avit_item' && event.avit === id && event.done),
    items: (id = ID) => events.filter(event => event.type === 'avit_item' && event.avit === id),
    command: name => calls.filter(call => call.command === name),
    /** The work directory, the session and the saved report are gone. */
    cleaned() {
      return {
        works: works.length > 0 && works.every(work => !fs.existsSync(work)),
        sessions: store.sessions.size,
        reports: saved.filter(item => fs.existsSync(item.mdPath)).length,
      };
    },
  });
  return context;
}

module.exports = {
  ID,
  OTHER,
  INSTANCE,
  PROFILE,
  FP_RESOLVED,
  TP_RESOLVED,
  TUNED,
  report,
  ok,
  option,
  isolateEnvironment,
  avitReviewFixture,
};
