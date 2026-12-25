'use strict';

/**
 * Sidekick: portfolio reporting and bulk operations, driven through `threatlint sidekick …` so the CLI and
 * the Workbench behave identically. Quick reads are plain requests; long work (vReports, Find Projects,
 * powered loadouts, AVIT closure and reversal, bulk triage) runs as a job whose JSON-line progress the
 * page polls. One job of each kind runs at a time; a job can be cancelled.
 *
 * AVIT closure and reversal and bulk Semgrep triage write outside review sets (manual-writes.cjs): each runs in the
 * Workbench's update lane, one at a time with every set's updates, and an AVIT closure or reversal is refused while a
 * set holds an AVIT it could reach. Closing selected AVITs names them by number, so only those count; closing every
 * match of a query, or reversing a closure (by record ID), could reach any AVIT on the configured instance.
 *
 * A Sidekick child that may ask a source gets the Workbench's source-control hand-off
 * (integrations.scmCredentials(), scm-handoff.cjs) in its environment, resolved for that run, and its error
 * and log lines are redacted of the handed tokens. An injected integrations.sidekickCli receives the
 * hand-off as a fourth argument, { env }.
 *
 * The list of Azure DevOps organizations needs names only, and every member and a signed-out page may read
 * it. So no secret is opened, minted or received for it: the names come from
 * integrations.sourceOrganizations() (null: no saved connection, so the CLI names its own sign-ins). Saving a
 * loadout and importing a vReport ask no source either: they get the default one's name, and no token.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { handle, HttpError } = require('../http.cjs');
const { NO_HANDOFF, handoffFor } = require('../scm-handoff.cjs');
const servicenow = require('../servicenow.cjs');
const {
  createManualWrites,
  configuredInstance,
  serviceNowRecord,
  serviceNowInstance,
} = require('../manual-writes.cjs');
const { OWN_WORK } = require('../work-scope.cjs');

const NAME = /^[\w .@+-]{3,80}$/;
const ID = /^[0-9a-f]{32}$/;
const REPO = /^[A-Za-z0-9._\- ]{1,200}$/;
const ORG = /^[A-Za-z0-9][A-Za-z0-9-]{0,49}$/;
const JOB_KINDS = new Set(['report', 'find', 'powered', 'avit-close', 'avit-reverse', 'triage']);
const MAX_JOBS_KEPT = 30;
const WAITING_FOR_LANE =
  'Waiting for another service update to finish (updates run one at a time across the Workbench)';
const MATCHING_HINT =
  'Closing every matching AVIT could reach any AVIT on the instance: select the AVITs to close instead, and only those count.';
const REVERSAL_HINT =
  'A reversal reopens AVITs by record ID, so it could reach any AVIT on the instance.';

/** Commands that ask no source: what Sidekick keeps on this computer, and ServiceNow. They get no source token. */
const NO_SOURCE_COMMANDS = new Set([
  ...['loadouts', 'loadout-delete', 'runs', 'rows', 'run-delete', 'trends', 'actions'],
  ...['actions-purge', 'owner-cache-clear', 'avit-search'],
]);

/**
 * `work` (work-scope.cjs) says whose jobs are shown and stops them when the person lost the role.
 * `manualWrites` (manual-writes.cjs) is the Workbench's; without it the routes get a lane and claims of their own.
 */
function registerSidekickRoutes(
  app,
  { integrations = {}, manualWrites = createManualWrites(), work = OWN_WORK } = {},
) {
  const pythonCli = require('../python-cli.cjs');
  const scmCredentials = integrations.scmCredentials || (async () => NO_HANDOFF);
  const sourceOrganizations = integrations.sourceOrganizations || (async () => null);
  /**
   * The hand-off of one command. organization is what a job was started for; a command that answers at
   * once is for what is open now.
   */
  const handoffOf = async ([command], organization) =>
    NO_SOURCE_COMMANDS.has(command) ? NO_HANDOFF : scmCredentials({ work: organization });
  /** Run a Sidekick command with its hand-off; its error and log lines are redacted of the tokens. */
  async function run(args, input, onLine, scm) {
    const redacting = onLine
      ? (event, child) =>
          onLine(
            event?.type === 'log' ? { ...event, message: scm.redact(event.message) } : event,
            child,
          )
      : undefined;
    const result = integrations.sidekickCli
      ? await integrations.sidekickCli(args, input, redacting, { env: scm.env })
      : await cli(args, input, redacting, scm.env);
    return { ...result, error: scm.redact(result.error || '') };
  }
  const jobs = new Map();
  let runningJobs = 0;

  /** Run `threatlint sidekick <args>`; resolve {code, json, error}. */
  function cli(args, input, onLine, scmEnv = {}) {
    const pythonpath = pythonCli.childPythonPath(process.env.PYTHONPATH);
    return new Promise((resolve, reject) => {
      const child = spawn(
        pythonCli.python(),
        pythonCli.pythonArgs([
          '-c',
          'from threatlint.cli import main; main()',
          'sidekick',
          ...args,
        ]),
        {
          env: { ...process.env, ...scmEnv, PYTHONPATH: pythonpath, PYTHONIOENCODING: 'utf-8' },
          windowsHide: true,
        },
      );
      let stdout = '',
        stderr = '',
        pending = '';
      child.stdout.on('data', chunk => {
        stdout += chunk;
      });
      child.stderr.on('data', chunk => {
        stderr += chunk;
        pending += chunk;
        const lines = pending.split(/\r?\n/);
        pending = lines.pop();
        for (const line of lines) {
          try {
            onLine?.(JSON.parse(line));
          } catch {
            /* plain log line */
          }
        }
      });
      child.on('error', error =>
        reject(
          error.code === 'ENOENT'
            ? new HttpError('Python was not found. Set THREATLINT_PYTHON.', 503)
            : error,
        ),
      );
      child.on('close', code => {
        let json = null;
        try {
          json = JSON.parse(stdout.trim().split(/\r?\n/).pop() || 'null');
        } catch {
          /* not JSON */
        }
        const error = (
          stderr
            .trim()
            .split(/\r?\n/)
            .reverse()
            .find(line => line.startsWith('ERROR:')) || ''
        ).replace(/^ERROR:\s*/, '');
        resolve({ code, json, error, child });
      });
      if (input !== undefined) child.stdin.end(input);
      else child.stdin.end();
      if (onLine) onLine({ type: 'started' }, child);
    });
  }

  async function call(args, input, scm) {
    const result = await run(args, input, undefined, scm ?? (await handoffOf(args)));
    if (result.code !== 0) throw new HttpError(result.error || 'Sidekick command failed', 400);
    return result.json;
  }

  /** The empty hand-off keeps the CLI from naming the sign-ins it has itself on this computer. */
  const namesOnly = connected => (connected ? handoffFor([], { only: true }) : NO_HANDOFF);

  /** The configured organizations as the CLI names them, then those of the saved connections. */
  async function organizations(connected) {
    const answer = await call(['orgs'], undefined, namesOnly(connected));
    if (!connected?.length) return answer;
    const names = [...new Set([...(answer?.organizations ?? []), ...connected])];
    return { ...answer, organizations: names, default: names[0] };
  }

  /** Runs a command that files repositories under the organization the request names, else the default one. */
  async function fileUnder(organization, args, input) {
    const connected = await sourceOrganizations();
    // With no name of a connection the CLI finds the default one itself.
    const name =
      organization || (connected?.length ? (await organizations(connected)).default : '');
    return call([...args, ...(name ? ['--organization', name] : [])], input, namesOnly(connected));
  }

  /** A job of the scope shown now (work-scope.cjs). */
  function jobFor(id) {
    const job = jobs.get(String(id));
    if (!work.owns(job)) throw new HttpError('Job not found', 404);
    return job;
  }

  function cancel(job) {
    if (job.state !== 'running') return;
    job.state = 'cancelling';
    fs.writeFileSync(job.cancelFile, 'cancel');
    job.waiting.abort();
  }

  /**
   * `organization` is what the job is for (work-scope.cjs), null for own work.
   * `writes` (records for manualWrites, possibly none) makes the job a write outside review sets: refused now while
   * a set holds one of them, else run in the update lane, saying so while it waits for its turn.
   */
  function startJob(organization, kind, args, input, { writes } = {}) {
    if ([...jobs.values()].some(job => job.kind === kind && job.state === 'running'))
      throw new HttpError(`A ${kind} job is already running`, 409);
    if (writes) manualWrites.check(writes, organization);
    const id = crypto.randomUUID();
    // Cancelling writes this file; the CLI polls it, so cancel works the same on Windows and macOS.
    const cancelFile = path.join(require('node:os').tmpdir(), `threatlint-sidekick-cancel-${id}`);
    const job = {
      id,
      kind,
      organization,
      state: 'running',
      progress: null,
      log: [],
      result: null,
      error: null,
      startedAt: Date.now(),
      child: null,
      cancelFile,
      // Takes a write still waiting for the update lane out of it when the job is cancelled.
      waiting: new AbortController(),
    };
    jobs.set(id, job);
    const onLine = (event, child) => {
      if (child) {
        job.child = child;
        return;
      }
      if (event.type === 'progress') job.progress = event;
      else if (event.type === 'log') {
        job.log.push(event.message);
        if (job.log.length > 200) job.log.shift();
      }
    };
    const jobArgs = [...args, '--cancel-file', cancelFile];
    const execute = async () => run(jobArgs, input, onLine, await handoffOf(jobArgs, organization));
    runningJobs++;
    const ended = work.track(organization, () => cancel(job));
    Promise.resolve()
      .then(() => {
        if (!writes) return execute();
        job.progress = { type: 'progress', detail: WAITING_FOR_LANE };
        return manualWrites.run(
          writes,
          () => {
            job.progress = null;
            return execute();
          },
          { signal: job.waiting.signal, organization },
        );
      })
      .then(
        result => {
          job.state =
            result.code === 0 ? 'done' : job.state === 'cancelling' ? 'cancelled' : 'error';
          job.result = result.json;
          job.error = result.code === 0 ? null : result.error || 'Sidekick command failed';
          fs.rmSync(cancelFile, { force: true });
        },
        error => {
          // Cancelled while it waited for the update lane: nothing ran.
          const cancelled = job.state === 'cancelling' && error.name === 'AbortError';
          job.state = cancelled ? 'cancelled' : 'error';
          job.error = cancelled ? null : error.message;
          if (job.progress?.detail === WAITING_FOR_LANE) job.progress = null;
          fs.rmSync(cancelFile, { force: true });
        },
      )
      .finally(() => {
        ended();
        runningJobs--;
      });
    while (jobs.size > MAX_JOBS_KEPT) jobs.delete(jobs.keys().next().value);
    return { jobId: id };
  }

  const text = (value, max = 500) => (typeof value === 'string' ? value.trim().slice(0, max) : '');
  const int = (value, min, max, fallback) => {
    const n = Number.parseInt(value, 10);
    return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
  };
  const need = (value, pattern, what) => {
    if (!pattern.test(value)) throw new HttpError(`Invalid ${what}`);
    return value;
  };
  /**
   * What an AVIT closure could update: the selected AVITs by number when every one names it, else (every match of a
   * query, or a selection without numbers) any AVIT on the instance. With no saved instance there is nothing to
   * check: the CLI, which writes only to the saved one, refuses.
   */
  function closureWrites(selected) {
    const instance = configuredInstance();
    if (!instance) return [];
    const numbers = (selected || []).map(r => String(r.number || '').toUpperCase());
    if (selected?.length && numbers.every(number => servicenow.AVIT_PATTERN.test(number)))
      return numbers.map(number => serviceNowRecord(instance, number));
    return [serviceNowInstance(instance, MATCHING_HINT)];
  }

  // ── Reads ────────────────────────────────────────────────────────────────
  app.get(
    '/api/sidekick/orgs',
    handle(async () => organizations(await sourceOrganizations())),
  );
  app.get(
    '/api/sidekick/loadouts',
    handle(() => call(['loadouts'])),
  );
  app.get(
    '/api/sidekick/runs',
    handle(req =>
      call([
        'runs',
        ...(req.query.loadout ? ['--loadout', text(req.query.loadout, 80)] : []),
        '--limit',
        String(int(req.query.limit, 1, 200, 20)),
        '--offset',
        String(int(req.query.offset, 0, 1e6, 0)),
      ]),
    ),
  );
  app.get(
    '/api/sidekick/runs/:id/rows',
    handle(req =>
      call([
        'rows',
        need(req.params.id, ID, 'run'),
        '--project',
        text(req.query.project, 200),
        '--repository',
        text(req.query.repository, 200),
        '--limit',
        String(int(req.query.limit, 1, 1000, 100)),
        '--offset',
        String(int(req.query.offset, 0, 1e7, 0)),
      ]),
    ),
  );
  app.get(
    '/api/sidekick/runs/:id/workbook',
    handle(async (req, res) => {
      const runs = await call(['runs', '--limit', '200']);
      const found = (runs.runs || []).find(item => item.id === need(req.params.id, ID, 'run'));
      if (!found || !found.workbook || !fs.existsSync(found.workbook))
        throw new HttpError('Workbook not found', 404);
      // Wait for the stream: `handle` would otherwise see no payload and end the response as a 204 first.
      await new Promise((resolve, reject) =>
        res.download(found.workbook, path.basename(found.workbook), { dotfiles: 'allow' }, error =>
          error && !res.headersSent ? reject(error) : resolve(),
        ),
      );
    }),
  );
  app.get(
    '/api/sidekick/trends',
    handle(req =>
      call([
        'trends',
        need(text(req.query.loadout, 80), NAME, 'loadout'),
        '--months',
        String(int(req.query.months, 0, 120, 12)),
      ]),
    ),
  );
  app.get(
    '/api/sidekick/actions',
    handle(req =>
      call([
        'actions',
        ...(req.query.id ? ['--id', need(String(req.query.id), ID, 'action')] : []),
        '--limit',
        String(int(req.query.limit, 1, 1000, 200)),
      ]),
    ),
  );
  app.get(
    '/api/sidekick/owner',
    handle(req => {
      if (req.query.email)
        return call([
          'owner',
          '--email',
          need(text(req.query.email, 200), /^[^\s@^]+@[^\s@^]+$/, 'email'),
          ...(req.query.refresh ? ['--refresh'] : []),
        ]);
      return call([
        'owner',
        '--repository',
        need(text(req.query.repository, 200), REPO, 'repository'),
        '--project',
        need(text(req.query.project, 200), REPO, 'project'),
        ...(req.query.organization
          ? ['--organization', need(text(req.query.organization, 50), ORG, 'organization')]
          : []),
      ]);
    }),
  );

  // ── Changes ──────────────────────────────────────────────────────────────
  app.post(
    '/api/sidekick/loadouts',
    handle(req => {
      const lines = Array.isArray(req.body?.entries)
        ? req.body.entries
            .map(e => [e.repo, e.project, e.organization].filter(Boolean).join(', '))
            .join('\n')
        : text(req.body?.text, 200_000);
      return fileUnder(
        req.body?.organization && need(text(req.body.organization, 50), ORG, 'organization'),
        [
          'loadout-save',
          need(text(req.body?.name, 80), NAME, 'loadout name'),
          ...(req.body?.renameFrom ? ['--rename-from', text(req.body.renameFrom, 80)] : []),
        ],
        lines,
      );
    }),
  );
  app.delete(
    '/api/sidekick/loadouts/:name',
    handle(req => call(['loadout-delete', need(String(req.params.name), NAME, 'loadout name')])),
  );
  app.delete(
    '/api/sidekick/runs/:id',
    handle(req => call(['run-delete', need(req.params.id, ID, 'run')])),
  );
  app.post(
    '/api/sidekick/branches',
    handle(req =>
      call([
        'branches',
        need(text(req.body?.repository, 200), REPO, 'repository'),
        '--project',
        need(text(req.body?.project, 200), REPO, 'project'),
        ...(req.body?.organization
          ? ['--organization', need(text(req.body.organization, 50), ORG, 'organization')]
          : []),
        '--stale-days',
        String(int(req.body?.staleDays, 1, 365, 90)),
      ]),
    ),
  );
  app.post(
    '/api/sidekick/import',
    handle(async req => {
      const content =
        typeof req.body?.content === 'string' ? Buffer.from(req.body.content, 'base64') : null;
      if (!content || content.length < 100 || content.slice(0, 2).toString() !== 'PK')
        throw new HttpError('Upload an .xlsx workbook');
      const temp = path.join(
        require('node:os').tmpdir(),
        `threatlint-import-${crypto.randomUUID()}.xlsx`,
      );
      fs.writeFileSync(temp, content, { mode: 0o600 });
      try {
        return await fileUnder('', [
          'import',
          temp,
          '--loadout',
          need(text(req.body?.loadout, 80), NAME, 'loadout'),
          ...(req.body?.date
            ? ['--date', need(text(req.body.date, 10), /^\d{4}-\d{2}-\d{2}$/, 'date')]
            : []),
        ]);
      } finally {
        fs.rmSync(temp, { force: true });
      }
    }),
  );
  app.post(
    '/api/sidekick/owner-cache/clear',
    handle(() => call(['owner-cache-clear'])),
  );
  app.post(
    '/api/sidekick/actions/purge',
    handle(req =>
      call([
        'actions-purge',
        String(int(req.body?.days, 1, 3650, 90)),
        ...(req.body?.includeReversible ? ['--include-reversible'] : []),
      ]),
    ),
  );
  app.post(
    '/api/sidekick/avit/search',
    handle(req =>
      call(
        [
          'avit-search',
          '--limit',
          String(int(req.body?.limit, 1, 500, 100)),
          '--offset',
          String(int(req.body?.offset, 0, 1e7, 0)),
        ],
        JSON.stringify(Array.isArray(req.body?.conditions) ? req.body.conditions.slice(0, 30) : []),
      ),
    ),
  );

  // ── Jobs ─────────────────────────────────────────────────────────────────
  app.post(
    '/api/sidekick/jobs',
    handle(req => {
      const kind = String(req.body?.kind || '');
      if (!JOB_KINDS.has(kind)) throw new HttpError('Unknown job');
      const b = req.body || {};
      // The organization the starting page shows, null when it did not say (report-writer.cjs startWork()).
      const organization = work.start(b.organization ?? null);
      if (kind === 'report')
        return startJob(organization, kind, [
          'report',
          need(text(b.loadout, 80), NAME, 'loadout'),
          '--stale-days',
          String(int(b.staleDays, 1, 365, 90)),
          '--workers',
          String(int(b.workers, 1, 32, 10)),
          ...(b.onlyFailedFrom
            ? ['--only-failed-from', need(String(b.onlyFailedFrom), ID, 'run')]
            : []),
        ]);
      if (kind === 'find')
        return startJob(
          organization,
          kind,
          ['find'],
          (Array.isArray(b.names) ? b.names : String(b.names || '').split(/\r?\n/))
            .map(n => String(n).trim())
            .filter(Boolean)
            .slice(0, 5000)
            .join('\n'),
        );
      if (kind === 'powered')
        return startJob(organization, kind, [
          'powered',
          need(String(b.id || ''), /^[a-z0-9-]{3,40}$/, 'powered loadout'),
        ]);
      if (kind === 'avit-close') {
        const reason = need(text(b.reason, 1000), /\S/, 'reason');
        const selected = Array.isArray(b.records) ? b.records.slice(0, 5000) : null;
        const spec = selected
          ? {
              records: selected.map(r => ({
                sys_id: need(String(r.sysId || r.sys_id || ''), ID, 'record'),
                state: String(r.state ?? ''),
                active: String(r.active ?? 'true'),
              })),
            }
          : { conditions: Array.isArray(b.conditions) ? b.conditions.slice(0, 30) : [] };
        return startJob(
          organization,
          kind,
          ['avit-close', '--reason', reason, '--yes'],
          JSON.stringify(spec),
          {
            writes: closureWrites(selected),
          },
        );
      }
      if (kind === 'avit-reverse') {
        const instance = configuredInstance();
        return startJob(
          organization,
          kind,
          [
            'avit-reverse',
            need(String(b.actionId || ''), ID, 'action'),
            '--reason',
            need(text(b.reason, 1000), /\S/, 'reason'),
            '--yes',
          ],
          undefined,
          { writes: instance ? [serviceNowInstance(instance, REVERSAL_HINT)] : [] },
        );
      }
      // Bulk Semgrep triage names a project and rule, not a record a set claims: it only waits for its turn.
      return startJob(
        organization,
        kind,
        [
          'triage',
          '--project',
          need(text(b.project, 200), /^[\w ./@-]{1,200}$/, 'project'),
          '--mode',
          b.mode === 'secrets' ? 'secrets' : 'sast',
          ...(b.mode === 'secrets'
            ? ['--secret-type', need(text(b.secretType, 200), /\S/, 'secret type')]
            : ['--rule', need(text(b.rule, 300), /^[\w.:-]+$/, 'rule')]),
          '--note',
          need(text(b.note, 1000), /\S/, 'note'),
          '--workers',
          String(int(b.workers, 1, 16, 4)),
          '--yes',
        ],
        undefined,
        { writes: [] },
      );
    }),
  );
  app.get(
    '/api/sidekick/jobs/:id',
    handle(req => {
      const job = jobFor(req.params.id);
      return {
        id: job.id,
        kind: job.kind,
        state: job.state,
        progress: job.progress,
        log: job.log.slice(-20),
        result: job.result,
        error: job.error,
      };
    }),
  );
  app.post(
    '/api/sidekick/jobs/:id/cancel',
    handle(req => {
      const job = jobFor(req.params.id);
      cancel(job);
      return { state: job.state };
    }),
  );
  return {
    get active() {
      return runningJobs > 0;
    },
  };
}

module.exports = { registerSidekickRoutes };
