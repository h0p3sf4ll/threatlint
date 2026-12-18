'use strict';

/**
 * The one-shot sealing pass at Workbench start (desktop, npm start and each profile worker): the files
 * in $THREATLINT_HOME that an older build saved with a secret in plaintext are rewritten sealed
 * (secret-box.cjs), so no secret stays in plaintext only because nobody saved it again.
 *
 * - Node seals the files it writes itself, synchronously: servicenow.json and semgrep.json
 *   (threatlint-config.cjs), defectdojo.json and sonarqube.json (scanners.cjs), and the legacy
 *   tracker-<id>.json (ticket-ingestion.cjs sealLegacyTrackers, which returns the ids it sealed). Each
 *   is a no-op when nothing is in plaintext.
 * - The CLI seals the files only Python writes (ado.json, gitlab.json, bitbucket.json):
 *   `threatlint setup --seal-secrets --json` runs once in the background and is not awaited.
 *
 * A failure is logged as one fixed line (never a value or an error's own text) and is never fatal: the
 * files stay as saved and the next start tries again. The integrations registry and the shared-library
 * sign-in seal themselves when they load.
 */

const threatlintConfig = require('./threatlint-config.cjs');
const scanners = require('./scanners.cjs');

/** [what is sealed, the step]; a step returns true when it rewrote a file. */
const STEPS = Object.freeze([
  ['servicenow.json', () => threatlintConfig.sealSavedServiceNow()],
  ['semgrep.json', () => threatlintConfig.sealSavedSemgrep()],
  ['defectdojo.json', () => scanners.sealSaved('dojo')],
  ['sonarqube.json', () => scanners.sealSaved('sonar')],
  ['tracker-<id>.json', () => require('./ticket-ingestion.cjs').sealLegacyTrackers().length > 0],
]);
const SEAL_SECRETS = Object.freeze(['setup', '--seal-secrets', '--json']);

/**
 * Runs the pass. Returns { sealed, cli }: the names Node rewrote, and the background CLI run, a promise
 * that always resolves (to its exit code, or null when it could not run).
 */
function sealSecretsAtStart({
  log = message => console.error(message),
  runCli = (...args) => require('./python-cli.cjs').runCli(...args),
} = {}) {
  const sealed = [];
  for (const [name, step] of STEPS) {
    try {
      if (step()) sealed.push(name);
    } catch {
      log(`Secrets at rest: ${name} could not be sealed; it was left as saved.`);
    }
  }
  const failed = () =>
    log(
      'Secrets at rest: `threatlint setup --seal-secrets` did not finish; Azure DevOps, GitLab and Bitbucket sign-ins were left as saved.',
    );
  const cli = Promise.resolve()
    .then(() => runCli([...SEAL_SECRETS]))
    .then(
      result => {
        if (result?.code !== 0) failed();
        return result?.code ?? null;
      },
      () => {
        failed();
        return null;
      },
    );
  return { sealed, cli };
}

module.exports = { sealSecretsAtStart, SEAL_SECRETS };
