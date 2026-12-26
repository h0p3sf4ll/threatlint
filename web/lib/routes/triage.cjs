'use strict';

/**
 * Acting on FP-review verdicts: close a ServiceNow AVIT as a false positive with the report attached,
 * then tune Semgrep so the same finding stays quiet. Both act only on findings the findings reviewer marked
 * FALSE POSITIVE, and only after the user confirms in the UI. Credentials and tokens are used per
 * request and never stored.
 *
 * Every write to ServiceNow, Semgrep or SonarQube here respects review sets (manual-writes.cjs): it is refused with
 * 409 while a set holds the record, and otherwise runs in the Workbench's update lane, one at a time with the sets'
 * updates. Trivy, MobSF, ABAP, CodeSonar and Datadog tuning only saves local files, so it does neither.
 */

const fs = require('node:fs');
const { requireDocument } = require('../report-document.cjs');
const { field } = require('../reports.cjs');
const { canonicalAgentId } = require('../agents.cjs');
const { handle, HttpError } = require('../http.cjs');
const { OWN_WORK } = require('../work-scope.cjs');
const servicenow = require('../servicenow.cjs');
const onePager = require('../one-pager.cjs');
const semgrep = require('../semgrep-cloud.cjs');
const scanners = require('../scanners.cjs');
const { onFirstUse } = require('../scan-import/vocabulary.cjs');
const {
  createManualWrites,
  configuredInstance,
  serviceNowRecord,
  scannerRecord,
} = require('../manual-writes.cjs');

// The Semgrep bridge loads with the first false-positive close that needs it, not with the Workbench.
const fromWriteBack = onFirstUse(() => require('../scan-import/write-back.cjs'));

const FINDINGS_REVIEWER = 'appsec-findings-reviewer';
const NO_ORIGIN =
  'The library does not keep which scanner this finding came from, so it cannot be tuned from a working copy. Its owner can tune it from the original report.';
const AVIT_TOKEN = /\bAVIT\d{7,15}\b/g;

/** The AVIT a finding refers to, from its Original finding field, title, or body; exactly one is required. */
function avitFor(finding) {
  for (const text of [
    field(finding.body, 'Original finding|Original ID|Original finding ID'),
    finding.title,
    finding.body,
  ]) {
    const found = [
      ...new Set(
        String(text || '')
          .toUpperCase()
          .match(AVIT_TOKEN) || [],
      ),
    ];
    if (found.length === 1) return found[0];
    if (found.length > 1)
      throw new HttpError(
        `${finding.id} references several AVITs (${found.join(', ')}); close them from a report with one AVIT per finding`,
      );
  }
  throw new HttpError(`${finding.id} does not reference an AVIT number`);
}

/** `manualWrites` (manual-writes.cjs) is the Workbench's; without it the routes get a lane and claims of their own. */
function registerTriageRoutes(
  app,
  {
    reports,
    scannerPolicies,
    integrations = {},
    manualWrites = createManualWrites(),
    organizationModel,
    work = OWN_WORK,
  },
) {
  const fetchImpl = integrations.fetchImpl;
  const tokenFor = integrations.semgrepToken || semgrep.semgrepToken;

  function falsePositive(reportId, findingId) {
    const located = typeof reportId === 'string' ? reports.find(reportId) : null;
    if (!located) throw new HttpError('Report not found', 404);
    const { report } = located;
    if (canonicalAgentId(report.agentId) !== FINDINGS_REVIEWER)
      throw new HttpError('Only Finding Review reports can close AVITs or tune Semgrep');
    const finding = reports.read(report).findings.find(item => item.id === findingId);
    if (!finding) throw new HttpError('Finding not found in this report', 404);
    if (finding.disposition !== 'FALSE POSITIVE')
      throw new HttpError(
        `${finding.id} is ${finding.disposition || 'not triaged'}, not FALSE POSITIVE`,
      );
    return { report, finding, session: located.session };
  }

  /** The scanner a false positive came from, in lower case; '' when nothing says it. */
  function originOf({ report, finding }) {
    const origin =
      field(finding.body, 'Scanner origin') ||
      (report.source?.tool === 'sonar' ? 'sonarqube' : report.source?.scanner) ||
      '';
    // The library keeps no scanner of a report, so a copy has only what the text of the finding says.
    if (!origin && report.copyOf) throw new HttpError(NO_ORIGIN, 409);
    return origin.toLowerCase();
  }
  /** The SonarQube issue that a false positive names, and the server it is changed on. */
  function sonarIssue({ report, finding }) {
    const issue =
      /\bSONAR-(?:HOTSPOT-)?[A-Za-z0-9_-]{6,64}\b/.exec(
        field(finding.body, 'Original finding'),
      )?.[0] || (report.source?.tool === 'sonar' ? report.source.reference : null);
    if (!issue)
      throw new HttpError(
        'No exact SonarQube issue reference was recorded; supply a SonarQube export with issue keys',
        409,
      );
    return { issue, connection: scanners.connection('sonar') };
  }

  // What the person is asked to confirm. The finding may be another member's text, so the page shows
  // which issue it names and where, and sends both back.
  app.get(
    '/api/triage/scanner-tuning',
    handle(req => {
      const named = falsePositive(req.query?.reportId, req.query?.findingId);
      if (!/sonarqube/.test(originOf(named))) return { scanner: originOf(named) };
      const { issue, connection } = sonarIssue(named);
      return { scanner: 'sonarqube', issue, server: connection.url };
    }),
  );

  // Scanner-native handling is deliberately per finding; never deactivate a shared rule/profile.
  app.post(
    '/api/triage/scanner-tuning',
    handle(async req => {
      if (req.body?.confirm !== true) throw new HttpError('Confirm scanner tuning first');
      const { report, finding, session } = falsePositive(req.body?.reportId, req.body?.findingId);
      const origin = originOf({ report, finding });
      if (/sonarqube/.test(origin)) {
        const { issue: ref, connection } = sonarIssue({ report, finding });
        const { issue, server } = req.body;
        if (issue !== ref || server !== connection.url)
          throw new HttpError(
            'This is not the SonarQube issue or server you confirmed any more. Nothing was changed. Try again.',
            409,
          );
        const result = await manualWrites.run([scannerRecord('sonar', connection.url, ref)], () =>
          scanners.resolveSonar(
            connection,
            ref,
            {
              disposition: 'FALSE POSITIVE',
              summary: finding.title,
              where: `Threatlint Findings: ${report.id} / ${finding.id}`,
            },
            { fetchImpl },
          ),
        );
        return { scanner: 'sonarqube', ...result };
      }
      if (origin === 'trivy') {
        let target;
        try {
          target = field(finding.body, 'Scanner target', { verbatim: true })
            ? JSON.parse(field(finding.body, 'Scanner target', { verbatim: true }))
            : report.source?.tuning;
          if (!target) throw new Error();
        } catch {
          throw new HttpError('The original Trivy finding has no precise ignore scope', 409);
        }
        if (
          !['vulnerabilities', 'misconfigurations', 'secrets', 'licenses'].includes(target.kind) ||
          typeof target.rule !== 'string' ||
          !target.rule ||
          target.rule.length > 200 ||
          /[\r\n]/.test(target.rule) ||
          typeof target.path !== 'string' ||
          !target.path ||
          target.path.length > 600 ||
          /[\r\n*?\[\]{}]/.test(target.path)
        )
          throw new HttpError(
            'Trivy tuning requires a finding kind, ID, and exact target path',
            409,
          );
        const expires = new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10);
        // JSON is valid YAML and quotes untrusted paths/IDs safely. An explicit path avoids a global ID suppression.
        const policy = {
          [target.kind]: [
            {
              id: target.rule,
              paths: [target.path],
              ...(target.kind === 'vulnerabilities' &&
              typeof target.purl === 'string' &&
              /^pkg:[^\r\n]{1,500}$/.test(target.purl)
                ? { purls: [target.purl] }
                : {}),
              statement: `False positive per Threatlint ${report.id}/${finding.id}`,
              expired_at: expires,
            },
          ],
        };
        const content = `${JSON.stringify(policy, null, 2)}\n`;
        const file = require('node:path').join(
          require('node:path').dirname(report.mdPath),
          `${report.id}-${finding.id}.trivyignore.yaml`,
        );
        fs.writeFileSync(file, content, { mode: 0o600 });
        const appliedLocally =
          scannerPolicies?.save(session, target, expires, report.id, finding.id) || false;
        return {
          scanner: 'trivy',
          action: 'saved-local-policy',
          appliedLocally,
          content,
          filename: '.trivyignore.yaml',
          expires,
          detail: appliedLocally
            ? 'Approved exception saved for future Workbench Trivy scans of these exact file bytes. Changed files require a new review. The downloadable policy supports external Trivy runs; no validation scan was run by this action.'
            : 'Path-scoped policy saved with this report. Merge it into your Trivy ignore policy and pass --ignorefile .trivyignore.yaml on subsequent scans. No matching source file was available for automatic Workbench tuning.',
        };
      }
      if (origin === 'mobsf' || origin === 'mobsfscan') {
        let target = null;
        try {
          target = field(finding.body, 'Scanner target', { verbatim: true })
            ? JSON.parse(field(finding.body, 'Scanner target', { verbatim: true }))
            : report.source?.tuning || null;
        } catch {
          target = null;
        }
        const evidencePath = String(finding.evidence?.[0] || '').split(':')[0];
        const rule = target?.rule || field(finding.body, 'Scanner rule');
        const relative = target?.path || evidencePath;
        if (
          typeof rule !== 'string' ||
          !/^[A-Za-z0-9_.-]{1,120}$/.test(rule) ||
          typeof relative !== 'string' ||
          !relative ||
          relative.length > 600 ||
          /[\r\n*?\[\]{}]/.test(relative) ||
          relative.startsWith('/') ||
          relative.split('/').some(part => part === '..' || part === '.')
        )
          throw new HttpError(
            'This MobSF finding has no exact rule and repository file to scope an exception to',
            409,
          );
        const expires = new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10);
        const appliedLocally =
          scannerPolicies?.save(
            session,
            { kind: 'mobsf', rule, path: relative },
            expires,
            report.id,
            finding.id,
          ) || false;
        return {
          scanner: 'mobsf',
          action: appliedLocally ? 'saved-local-exception' : 'not-saved',
          appliedLocally,
          expires,
          detail: appliedLocally
            ? `Exception saved: future Workbench MobSF scans skip ${rule} in ${relative} while that file's contents stay exactly as reviewed (until ${expires}). To change the ruleset itself (ignore a rule or path everywhere), use \`threatlint mobsf ruleset plan\`.`
            : `No matching source file is available in this workspace, so no exception was saved. Use \`threatlint mobsf ruleset plan\` to tune the ruleset, or add // mobsf-ignore: ${rule} on the reviewed line.`,
        };
      }
      if (origin === 'owasp-abap') {
        let target;
        try {
          target = field(finding.body, 'Scanner target', { verbatim: true })
            ? JSON.parse(field(finding.body, 'Scanner target', { verbatim: true }))
            : report.source?.tuning;
        } catch {
          target = null;
        }
        if (
          !target ||
          !/^(?:Check|Custom)[A-Za-z0-9]{2,80}$/.test(target.rule || '') ||
          typeof target.path !== 'string' ||
          !target.path ||
          target.path.length > 600 ||
          /[\r\n*?\[\]{}]/.test(target.path)
        )
          throw new HttpError(
            'This ABAP finding has no exact check and file to scope a suppression to',
            409,
          );
        const segments = target.path.replaceAll('\\', '/').split('/').filter(Boolean);
        // Absolute paths from the scanner's machine become a suffix glob that also matches the repository-relative path.
        const scoped = /^(?:[A-Za-z]:)?[\\/]/.test(target.path)
          ? `**/${segments.slice(-3).join('/')}`
          : segments.join('/');
        if (!/^[\w./*?-]{1,300}$/.test(scoped))
          throw new HttpError(
            'The ABAP file path cannot be expressed as a safe suppression pattern',
            409,
          );
        const expires = new Date(Date.now() + 180 * 86400000).toISOString().slice(0, 10);
        const entry = {
          check: target.rule,
          path: scoped,
          ...(typeof target.fingerprint === 'string' && /^[0-9a-f]{32}$/.test(target.fingerprint)
            ? { fingerprint: target.fingerprint }
            : {}),
          reason: `Reviewed false positive: Threatlint ${report.id}/${finding.id}`,
          review: `${report.id}/${finding.id}`,
          approved_by: req.body?.approvedBy
            ? String(req.body.approvedBy).slice(0, 200)
            : 'Workbench reviewer',
          expires,
        };
        const content = `${JSON.stringify({ schema: 'threatlint.abap-tuning/1', suppressions: [entry], disabled_checks: [] }, null, 2)}\n`;
        const filename = `threatlint-abap-tuning-${finding.id}.json`;
        fs.writeFileSync(
          require('node:path').join(
            require('node:path').dirname(report.mdPath),
            `${report.id}-${filename}`,
          ),
          content,
          { mode: 0o600 },
        );
        return {
          scanner: 'owasp-abap',
          action: 'prepared-suppression',
          content,
          filename,
          type: 'application/json',
          expires,
          detail: `Suppression prepared for ${target.rule} in ${scoped}${entry.fingerprint ? ' (this matched line only)' : ''}, expiring ${expires}. Merge it into threatlint-abap-tuning.json; \`threatlint abap scan --tuning\` then marks the finding suppressed in its SARIF. Nothing else changed.`,
        };
      }
      if (origin === 'codesonar' || origin === 'datadog-saist') {
        let target;
        try {
          target = field(finding.body, 'Scanner target', { verbatim: true })
            ? JSON.parse(field(finding.body, 'Scanner target', { verbatim: true }))
            : report.source?.tuning;
        } catch {
          target = null;
        }
        if (
          !target ||
          typeof target.rule !== 'string' ||
          !target.rule ||
          target.rule.length > 200 ||
          /[\r\n]/.test(target.rule) ||
          typeof target.path !== 'string' ||
          !target.path ||
          target.path.length > 600 ||
          /[\r\n*?\[\]{}]/.test(target.path)
        )
          throw new HttpError(
            'This finding has no exact rule and file to scope an exception to',
            409,
          );
        const label = origin === 'codesonar' ? 'CodeSonar' : 'Datadog SAIST';
        const expires = new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10);
        // A scoped record, not a rule change: one rule, one file, one line, with the review that justified it.
        const record = {
          scanner: origin,
          rule: target.rule,
          path: target.path,
          ...(Number.isInteger(target.line) ? { line: target.line } : {}),
          disposition: 'FALSE POSITIVE',
          statement: `False positive per Threatlint ${report.id}/${finding.id}: ${String(finding.title || '').slice(0, 200)}`,
          expires,
        };
        const content = `${JSON.stringify({ threatlintExceptions: [record] }, null, 2)}\n`;
        const filename = `${origin}-false-positive-${finding.id}.json`;
        fs.writeFileSync(
          require('node:path').join(
            require('node:path').dirname(report.mdPath),
            `${report.id}-${filename}`,
          ),
          content,
          { mode: 0o600 },
        );
        return {
          scanner: origin,
          action: 'prepared-exception',
          content,
          filename,
          type: 'application/json',
          expires,
          detail:
            origin === 'codesonar'
              ? `${label} exception prepared for ${target.rule} in ${target.path}. Mark the matching warning False Positive in the CodeSonar hub (warnings keep that state across analyses); the record documents the reviewed scope. Nothing was changed in CodeSonar.`
              : `${label} exception prepared for ${target.rule} in ${target.path}. Suppress the matching finding in Datadog Code Security or your SAIST configuration; the record documents the reviewed scope. Nothing was changed in Datadog.`,
        };
      }
      throw new HttpError(
        'Use the scanner-specific action for the recorded origin. Unknown scanner origins must be established before tuning.',
        409,
      );
    }),
  );

  app.post(
    '/api/servicenow/attach-review',
    handle(async req => {
      const { reportId, number, confirm, servicenow: connection } = req.body || {};
      if (confirm !== true) throw new HttpError('Confirm the ServiceNow attachment before posting');
      const ticket = servicenow.parseReviewTicket(number);
      const located = typeof reportId === 'string' ? reports.find(reportId) : null;
      if (!located) throw new HttpError('Report not found', 404);
      if (canonicalAgentId(located.report.agentId) !== FINDINGS_REVIEWER)
        throw new HttpError('Only Finding Review reports can be attached from this view');
      const credentials = servicenow.validateCredentials(connection);
      const action = await manualWrites.run([serviceNowRecord(credentials.instance, ticket)], () =>
        servicenow.attachReview(credentials, ticket, located.report, { fetchImpl }),
      );
      return { ok: true, actions: [action] };
    }),
  );

  app.post(
    '/api/servicenow/close-false-positive',
    handle(async req => {
      const { report, finding } = falsePositive(req.body?.reportId, req.body?.findingId);
      const avit = avitFor(finding);
      // Before the lane is waited for: the review is for the organization that is open now.
      const organization = work.current();
      const credentials = servicenow.validateCredentials(req.body?.servicenow);
      const records = [serviceNowRecord(credentials.instance, avit)];
      // A set's AVIT is refused before the one-page summary is rendered, and again when the update's turn comes.
      manualWrites.check(records);
      // The PDF report and its one-page summary are attached together.
      const document = requireDocument(report, (message, status) => {
        throw new HttpError(message, status);
      });
      const name = `${avit}-threatlint-fp-review.${document.ext}`;
      const files = [
        { name, content: fs.readFileSync(document.path), type: document.type },
        await onePager.attachment(report.mdPath, name, { avit, findingId: finding.id }),
      ];
      // The AVIT closure and its Semgrep tuning take one turn of the lane together.
      return manualWrites.run(records, () =>
        servicenow.resolveAvit(
          credentials,
          avit,
          { disposition: 'FALSE POSITIVE', files },
          {
            fetchImpl,
            reviewSemgrep: number =>
              fromWriteBack().reviewSemgrepAvit(number, {
                body: req.body || {},
                credentials,
                integrations,
                organizationModel,
                work: organization,
              }),
          },
        ),
      );
    }),
  );

  // Preview: the open Semgrep findings this tuning would ignore. Nothing changes until /ignore.
  app.post(
    '/api/semgrep/false-positive/matches',
    handle(async req => {
      falsePositive(req.body?.reportId, req.body?.findingId);
      const target = semgrep.validateTarget(req.body?.target);
      return semgrep.matchFindings(
        await tokenFor({ profile: req.body?.profile || undefined }),
        target,
        { fetchImpl },
      );
    }),
  );

  app.post(
    '/api/semgrep/false-positive/ignore',
    handle(async req => {
      const { report, finding } = falsePositive(req.body?.reportId, req.body?.findingId);
      let avit = null;
      try {
        avit = avitFor(finding);
      } catch {
        /* Semgrep tuning does not require an AVIT */
      }
      const note = `False positive per Threatlint ${report.label}, ${finding.id}${avit ? ` (ServiceNow ${avit})` : ''}: ${finding.title}`;
      const target = semgrep.validateTarget(req.body?.target);
      // The AVIT's Semgrep findings are what a set updating that AVIT tunes; without an AVIT, only the lane applies.
      const instance = avit && configuredInstance();
      const records = instance ? [serviceNowRecord(instance, avit)] : [];
      manualWrites.check(records);
      const token = await tokenFor({ profile: req.body?.profile || undefined });
      // Matched again in the lane, so only findings still open inside the narrow rule/repo/file scope are ignored.
      return manualWrites.run(records, async () => {
        const { deployment, matches } = await semgrep.matchFindings(token, target, { fetchImpl });
        const allowed = new Set(matches.map(match => match.id));
        const ids = (Array.isArray(req.body?.issueIds) ? req.body.issueIds.map(Number) : []).filter(
          id => allowed.has(id),
        );
        if (!ids.length)
          throw new HttpError(
            'None of the selected findings are still open for this rule, repository, and file',
            409,
          );
        return {
          deployment,
          ...(await semgrep.ignoreAsFalsePositive(token, deployment.slug, ids, note, {
            fetchImpl,
          })),
        };
      });
    }),
  );
}

module.exports = { registerTriageRoutes, avitFor };
