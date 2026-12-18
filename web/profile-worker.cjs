'use strict';

// Internal entry point. This port is never the public web app.
// Before anything can start a program: on Windows, search PATH only, never a working folder.
require('./lib/program-search.cjs');

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

async function main() {
  if (process.env.THREATLINT_WORKER_STDIN === '1') {
    const readline = require('node:readline').createInterface({ input: process.stdin });
    const config = await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('Worker configuration missing')), 10_000);
      readline.once('line', line => {
        clearTimeout(timeout);
        readline.close();
        try {
          resolve(JSON.parse(line));
        } catch {
          reject(new Error('Invalid worker configuration'));
        }
      });
    });
    process.env.THREATLINT_WORKER_TOKEN = config.token;
  }
  if (!/^[a-f0-9]{64}$/.test(process.env.THREATLINT_WORKER_TOKEN || ''))
    throw new Error('Worker gateway token required');
  // Repository checkouts must survive container restarts along with their session records.
  const temporary = path.join(os.homedir(), 'tmp');
  fs.mkdirSync(temporary, { recursive: true, mode: 0o700 });
  process.env.TMPDIR = temporary;
  process.env.TEMP = temporary;
  process.env.TMP = temporary;
  const workspace = path.join(os.homedir(), 'workspace');
  fs.mkdirSync(workspace, { recursive: true, mode: 0o700 });
  process.chdir(workspace);
  // A worker keeps the PATH its gateway gave it, plus the usual install locations, and never asks
  // a login shell: HOME is the profile directory, where the tenant's agents and CLIs also live, and
  // its shell start-up files must never run. PATH is extended once per process, so the call in
  // createWorkbench then starts nothing.
  require('./lib/system-env.cjs').extendPath(process.env, process.platform, {
    loginShell: false,
  });
  const workbench = require('./server.js');
  await new Promise(resolve =>
    workbench.server.listen(
      Number(process.env.PORT || 0),
      process.env.THREATLINT_WORKER_HOST || '127.0.0.1',
      resolve,
    ),
  );
  // The start's sealing pass (seal-at-start.cjs), after listen. Its background CLI run stops when the
  // worker closes, so no `threatlint setup --seal-secrets` outlives the worker. A test that boots the real
  // entry sets THREATLINT_WORKER_SEAL_CLI=0 (createProfileWorkers({ sealCli: false })) to start no CLI;
  // profileEnvironment never forwards it from the gateway's own environment.
  const sealing = new AbortController();
  const sealCli = process.env.THREATLINT_WORKER_SEAL_CLI !== '0';
  delete process.env.THREATLINT_WORKER_SEAL_CLI;
  void require('./lib/seal-at-start.cjs').sealSecretsAtStart({
    runCli: sealCli
      ? args => require('./lib/python-cli.cjs').runCli(args, { signal: sealing.signal })
      : async () => ({ code: 0, stdout: '', stderr: '' }),
  }).cli;
  process.send?.({ type: 'ready', port: workbench.server.address().port });
  let closing = false;
  async function close() {
    if (closing) return;
    closing = true;
    sealing.abort();
    await workbench.close();
    process.exit(0);
  }
  process.on('message', message => {
    if (message.action === 'close') close();
  });
  process.once('SIGINT', close);
  process.once('SIGTERM', close);
}
main().catch(() => {
  process.send?.({ type: 'error' });
  process.exit(1);
});
