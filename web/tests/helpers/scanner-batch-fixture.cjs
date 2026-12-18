'use strict';

/**
 * The DefectDojo / SonarQube review runner (createScannerBatch) over a scripted Threatlint CLI and a stub model, built
 * on an AVIT batch fixture (helpers/avit-batch-fixture.cjs): the same store, report writer, event list, gates, CLI
 * call list, review slots and record claims, so ServiceNow and scanner sets share them as they do in a Workbench.
 *
 *   const f = fixture(t, { slots: 2 });
 *   const s = scanners(f, { model: (reference, args) => abortable(hold.promise, args.signal) });
 *   await s.run(['DOJO-1', 'DOJO-2']);
 *
 * Model runs count in the AVIT fixture's models, modelActive and maxModelActive, so a test sees every review in
 * progress whatever its kind. hooks: model(reference, args, f) (may wait on a gate), search(options) (awaited before a
 * filter search answers; options carry its signal), found (the references a filter search returns),
 * disposition(reference) (default FALSE POSITIVE), allowPrivate (the private-network decision the runner hands every
 * CLI child; default privateHostsAllowed()).
 *
 * `cli` and `model` handle scanner work and hand anything else to the AVIT fixture's, so a Workbench built with them
 * runs both kinds. Configure the connection first: THREATLINT_DOJO_URL and THREATLINT_DOJO_TOKEN.
 */
const fs = require('node:fs');
const path = require('node:path');
const { createScannerBatch } = require('../../lib/scanner-batch.cjs');

const SCANNER_ATTACHMENT = /(?:defectdojo|sonarqube)-((?:DOJO|SONAR)-[\w-]+)\.md/;
const review = (reference, disposition) =>
  `# Finding Review\n\n## [FR-001] Synthetic finding\n**Original finding**: ${reference}; rule.x; fixture; file.js:1\n**Disposition**: ${disposition}\n**Severity**: LOW\n**Confidence**: CONFIRMED\n**Evidence**: file.js:1 passes the value as a bound parameter.\n**Verified Safe Behavior**: The value is parameterized on every path.\n`;

function scanners(f, hooks = {}) {
  const cli = async (args, options = {}) => {
    const [tool, command, reference] = args;
    if (!['dojo', 'sonar'].includes(tool)) return f.integrations.threatlintCli(args, options);
    f.calls.push({ args, options });
    if (command === 'fetch') {
      const searching = reference.startsWith('--');
      if (searching && hooks.search) await hooks.search(options);
      const found = searching ? hooks.found || [] : [reference];
      fs.writeFileSync(
        args[args.indexOf('-o') + 1],
        found.map(item => `## ${item} — synthetic finding\n`).join('\n'),
      );
      return { code: 0, stdout: '', stderr: '' };
    }
    if (command === 'checkout') {
      const repo = args[args.indexOf('--dir') + 1];
      fs.mkdirSync(repo, { recursive: true });
      fs.writeFileSync(path.join(repo, 'file.js'), 'fixture source\n');
      return {
        code: 0,
        stdout: JSON.stringify({ name: 'fixture', branch: 'main', file_path: 'file.js' }),
        stderr: '',
      };
    }
    throw new Error('Unexpected fixture command');
  };
  const model = async args => {
    const reference = SCANNER_ATTACHMENT.exec(args.userMessage)?.[1];
    if (!reference) return f.override(args);
    f.models.push({ id: reference, args });
    f.modelActive = (f.modelActive || 0) + 1;
    f.maxModelActive = Math.max(f.maxModelActive || 0, f.modelActive);
    try {
      if (hooks.model) await hooks.model(reference, args, f);
      return review(reference, hooks.disposition?.(reference) || 'FALSE POSITIVE');
    } finally {
      f.modelActive--;
    }
  };
  const batch = createScannerBatch({
    store: f.store,
    reports: f.reports,
    override: model,
    integrations: { threatlintCli: cli },
    reviewSlots: f.reviewSlots,
    claims: f.claims,
    allowPrivate: hooks.allowPrivate,
  });
  const message = { tool: 'dojo', provider: 'lmstudio', model: 'fixture' };
  return {
    batch,
    cli,
    model,
    message,
    /** One run; `set` ({ runId, name }) names it for other sets, as scanner-runs.cjs does. */
    run(references, options = {}, controller = new AbortController(), set = undefined) {
      return f.track(
        batch.run(
          { ...message, references: references.join(' '), ...options },
          f.send,
          controller,
          set,
        ),
      );
    },
    /** CLI fetches of one finding: how many times it was reviewed. */
    fetches: reference =>
      f.calls.filter(call => call.args[1] === 'fetch' && call.args[2] === reference).length,
  };
}

module.exports = { scanners };
