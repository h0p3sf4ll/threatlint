'use strict';

/**
 * The triage decisions of the open organization, for every member (organization-data/decisions.cjs):
 *
 *   GET /api/organization/decisions           the newest one of each decided finding: { organization,
 *                                             available, change, current, at, findings: [{ report,
 *                                             position, findingId, fingerprint, decision, disposition,
 *                                             by, at }] }
 *   GET /api/organization/decisions/:report   all of a report's, oldest first: { ..., version, findings:
 *                                             [{ positions, findingId, fingerprint, decisions: [id] }],
 *                                             decisions: [{ id, disposition, reason, safeBehavior, by,
 *                                             at, evidence, basis }] }
 *
 * available is false, with a notice, for a project without migration 0006. current is false when they are
 * the last known ones, of `at`. One is recorded on the page Evidence & paths, and over MCP
 * (scoped-intelligence.cjs). With no organization open the paths are not there.
 */
const model = require('../data/library-model.cjs');
const { outdated } = require('../organization-data/decisions.cjs');
const { organizationRequests } = require('../organization-data/open-organization.cjs');

function registerOrganizationDecisionRoutes(app, { organizationFor }) {
  const inOrganization = organizationRequests({ organizationFor });
  const about = ({ id, name }, { available, change, current, at }) => ({
    organization: { id, name },
    ...{ available, change, current, at },
    ...(available ? {} : { notice: outdated(name).message }),
  });

  app.get(
    '/api/organization/decisions',
    inOrganization(async open => {
      const known = await open.decisions.latest();
      const findings = [...known.reports].flatMap(([report, decided]) =>
        [...decided.findings].map(([position, newest]) => ({ report, position, ...newest })),
      );
      return { ...about(open, known), findings };
    }),
  );
  app.get(
    '/api/organization/decisions/:report',
    inOrganization(async (open, req) => {
      const report = model.reportIdOf(req.params.report);
      const known = await open.decisions.latest();
      await open.decisions.load([report]);
      const {
        version = null,
        findings = [],
        decisions = [],
      } = open.decisions.history(report) ?? {};
      return { ...about(open, known), report, version, findings, decisions };
    }),
  );
}

module.exports = { registerOrganizationDecisionRoutes };
