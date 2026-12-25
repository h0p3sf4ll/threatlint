'use strict';

/**
 * Session-scoped scans and server-owned fix plans. The client never supplies source edits. A scan
 * belongs to the organization that was open when it started (work-scope.cjs) and is found only there.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { HttpError } = require('./http.cjs');
const { runCli } = require('./python-cli.cjs');
const { OWN_WORK, sameScope } = require('./work-scope.cjs');
const { requireRepository } = require('./working-copies.cjs');

const LIMIT = 25;
const FIX_RULES = new Set(['TL-DEBUG-ENABLED', 'TL-PY-YAML', 'TL-TLS-VERIFY-OFF']);
const copy = value => structuredClone(value);
/** A scan as callers and the CLI see it, without whose it is. */
const shown = ({ organization: _organization, ...scan }) => copy(scan);

function createSecurityScanner({
  store,
  scannerPolicies,
  integrations = {},
  onScanComplete = () => {},
  isSessionBusy = () => false,
  work = OWN_WORK,
}) {
  const scans = new Map();
  const plans = new Map();
  const active = new Set();
  const controllers = new Map();
  const pending = new Set();
  let closed = false;
  const cli = integrations.securityScannerCli || integrations.threatlintCli || runCli;
  function sessionFor(id, organization) {
    const session = store.sessions.get(id);
    if (!session || !sameScope(session.organization, organization))
      throw new HttpError('Session not found', 404);
    requireRepository(session, 'scan it');
    return session;
  }
  const repoFor = session => fs.realpathSync(session.repoPath);
  const checkIdle = session => {
    if (closed) throw new HttpError('Security scanner is closing', 503);
    if (active.has(repoFor(session)) || isSessionBusy(session.id))
      throw new HttpError(
        'This repository has an active scan, fix, or review; wait for it to finish',
        409,
      );
  };
  function scanFor(id) {
    const scan = scans.get(id);
    if (!work.owns(scan)) throw new HttpError('Scan not found', 404);
    return scan;
  }
  async function invoke(args, input, signal, session) {
    const policies = scannerPolicies?.forSession(session) || [];
    let directory,
      policyFile = '';
    try {
      if (policies.length) {
        directory = fs.mkdtempSync(path.join(os.tmpdir(), 'threatlint-reviewed-policy-'));
        policyFile = path.join(directory, 'approved.json');
        fs.writeFileSync(policyFile, JSON.stringify(policies), { mode: 0o600 });
      }
      const result = await cli(['security-scanner', ...args], {
        input: input === undefined ? undefined : JSON.stringify(input),
        signal,
        env: { THREATLINT_REVIEWED_TRIVY_POLICY: policyFile },
      });
      if (result.code !== 0) {
        let detail = 'Security scanner failed; no clean result is claimed';
        try {
          detail = JSON.parse(result.stderr).error || detail;
        } catch {
          /* stderr may contain source or credentials */
        }
        throw new HttpError(detail);
      }
      try {
        return JSON.parse(result.stdout);
      } catch {
        throw new HttpError('Security scanner returned invalid output');
      }
    } finally {
      if (directory) fs.rmSync(directory, { recursive: true, force: true });
    }
  }
  const engineArgs = engines => engines.flatMap(engine => ['--engine', engine]);
  function track(promise) {
    pending.add(promise);
    promise.then(
      () => pending.delete(promise),
      () => pending.delete(promise),
    );
    return promise;
  }
  /** The limit counts one scope at a time: work in one organization never pushes out another's scans. */
  function trim(organization) {
    const kept = [...scans.values()].filter(scan => sameScope(scan.organization, organization));
    const ended = kept.filter(scan => scan.status !== 'running');
    for (const oldest of ended.slice(0, Math.max(0, kept.length - LIMIT))) {
      scans.delete(oldest.id);
      for (const [id, plan] of plans) if (plan.scanId === oldest.id) plans.delete(id);
    }
  }
  async function completed(scan, session) {
    try {
      await onScanComplete(copy(scan), session);
    } catch {
      scan.ingestionStatus = 'failed';
      scan.ingestionError = 'Scan finished but findings history could not be updated';
    }
  }
  /** named: the organization the starting page shows, null when it did not say (report-writer.cjs startWork()). */
  function start(body = {}, { named } = {}) {
    const organization = work.start(named);
    const session = sessionFor(body.sessionId, organization);
    checkIdle(session);
    const engines = body.engines ?? [];
    if (
      !Array.isArray(engines) ||
      engines.length > 3 ||
      engines.some(engine => !['semgrep', 'trivy', 'mobsf'].includes(engine))
    )
      throw new HttpError('Choose supported scanner engines');
    if ([...scans.values()].filter(item => item.status === 'running').length >= 3)
      throw new HttpError('Three scans are already running', 429);
    const id = crypto.randomUUID();
    const controller = new AbortController();
    const repo = repoFor(session);
    const scan = {
      id,
      sessionId: session.id,
      status: 'running',
      startedAt: Date.now(),
      findings: [],
      engines: [],
      requestedEngines: [...new Set(engines)],
      coverage: { status: 'unknown' },
      ...(organization ? { organization } : {}),
    };
    scans.set(id, scan);
    controllers.set(id, controller);
    active.add(repo);
    trim(organization);
    const ended = work.track(organization, () => controller.abort());
    void track(
      (async () => {
        try {
          Object.assign(
            scan,
            await invoke(
              ['scan', '--repo', repo, ...engineArgs(scan.requestedEngines)],
              undefined,
              controller.signal,
              session,
            ),
          );
          await completed(scan, session);
        } catch (error) {
          scan.status = controller.signal.aborted ? 'cancelled' : 'failed';
          scan.error = error.message;
        } finally {
          ended();
          scan.finishedAt = Date.now();
          controllers.delete(id);
          active.delete(repo);
        }
      })(),
    );
    return { id };
  }
  async function propose(id, body = {}) {
    const organization = work.start();
    const scan = scanFor(id);
    const session = sessionFor(scan.sessionId, organization);
    checkIdle(session);
    if (!['completed', 'partial'].includes(scan.status))
      throw new HttpError('Wait for a completed scan before proposing a fix');
    const repo = repoFor(session);
    if (scan.binding?.repository !== repo)
      throw new HttpError('The session repository changed; scan again', 409);
    active.add(repo);
    const controller = new AbortController();
    const operationId = crypto.randomUUID();
    controllers.set(operationId, controller);
    const ended = work.track(organization, () => controller.abort());
    try {
      const plan = await invoke(
        ['propose'],
        { scan: shown(scan), findingId: body.findingId },
        controller.signal,
      );
      const planId = crypto.randomUUID();
      plans.set(planId, { plan, scanId: id, sessionId: session.id, createdAt: Date.now() });
      while (plans.size > 100) plans.delete(plans.keys().next().value);
      return { ...copy(plan), id: planId, scanId: id, sessionId: session.id };
    } finally {
      ended();
      active.delete(repo);
      controllers.delete(operationId);
    }
  }
  async function apply(id, body = {}) {
    const organization = work.start();
    const record = plans.get(id);
    if (!record || !work.owns(scans.get(record.scanId)))
      throw new HttpError('Fix proposal not found', 404);
    if (body.sessionId !== undefined && record.sessionId !== body.sessionId)
      throw new HttpError('Fix proposal not found in this workspace', 404);
    if (record.applied) throw new HttpError('This fix has already been applied', 409);
    if (record.plan.canApply === false)
      throw new HttpError(
        record.plan.applyUnavailableReason ||
          'Local application is unavailable; apply the reviewed diff manually and scan again. No files were changed.',
      );
    const session = sessionFor(record.sessionId, organization);
    checkIdle(session);
    const repo = repoFor(session);
    if (record.plan.binding.repository !== repo)
      throw new HttpError('The session repository changed; scan again', 409);
    // Auto-apply opt-in is explicit, narrow, and recorded. No global enablement or implied permission.
    const policy = body.policy;
    const auto =
      policy?.autoApply === true &&
      Array.isArray(policy.rules) &&
      policy.rules.length > 0 &&
      policy.rules.every(rule => FIX_RULES.has(rule)) &&
      policy.rules.includes(record.plan.ruleId);
    if (body.confirm !== true && !auto)
      throw new HttpError('Review and confirm the proposed edit before applying');
    active.add(repo);
    const controller = new AbortController();
    const operationId = crypto.randomUUID();
    controllers.set(operationId, controller);
    const ended = work.track(organization, () => controller.abort());
    try {
      const previous = scans.get(record.scanId);
      const result = await invoke(
        [
          'apply',
          ...(body.confirm === true ? ['--confirm'] : []),
          ...engineArgs(previous.requestedEngines || []),
        ],
        { plan: record.plan, policy: auto ? policy : undefined },
        controller.signal,
        session,
      );
      const scanId = crypto.randomUUID();
      const scan = {
        ...result.scan,
        id: scanId,
        sessionId: session.id,
        startedAt: Date.now(),
        finishedAt: Date.now(),
        requestedEngines: previous.requestedEngines || [],
        parentScanId: previous.id,
        ...(organization ? { organization } : {}),
      };
      scans.set(scanId, scan);
      record.applied = true;
      trim(organization);
      await completed(scan, session);
      return { ...result, scan: shown(scan), scanId };
    } catch (error) {
      if (controller.signal.aborted)
        throw new HttpError(
          'Fix interrupted; inspect repository content and rescan before retrying. No completed validation is claimed.',
        );
      throw error;
    } finally {
      ended();
      active.delete(repo);
      controllers.delete(operationId);
    }
  }
  return {
    start,
    propose: (...args) => track(propose(...args)),
    apply: (...args) => track(apply(...args)),
    get: id => shown(scanFor(id)),
    list: sessionId =>
      [...scans.values()]
        .filter(scan => work.owns(scan) && (!sessionId || scan.sessionId === sessionId))
        .reverse()
        .map(shown),
    isBusy: sessionId => {
      const session = store.sessions.get(sessionId);
      return !!session && active.has(repoFor(session));
    },
    cancel(id) {
      scanFor(id);
      controllers.get(id)?.abort();
      return { ok: true };
    },
    async close() {
      closed = true;
      for (const controller of controllers.values()) controller.abort();
      await Promise.allSettled([...pending]);
    },
  };
}

module.exports = { createSecurityScanner };
