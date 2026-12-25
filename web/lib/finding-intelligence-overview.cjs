'use strict';

/** The ledger overview: latest findings per lineage and branch, repositories, trends and chain status. */
const {
  WEIGHTS,
  NOT_READ,
  effectiveDisposition,
  observedSeverity,
} = require('./finding-intelligence-model.cjs');

function matchesScope(provenance, filters) {
  return (
    (!filters.repoId || provenance.repo.id === filters.repoId) &&
    ['branch', 'commit', 'contentDigest'].every(
      key => !filters[key] || provenance[key] === filters[key],
    )
  );
}
/** Every recorded observedAt for each ingestion id, in ledger order (a hand-edited ledger may repeat an id). */
function observationTimes(state) {
  const times = new Map();
  for (const ingestion of state.ingestions) {
    if (times.has(ingestion.id)) times.get(ingestion.id).push(ingestion.observedAt);
    else times.set(ingestion.id, [ingestion.observedAt]);
  }
  return times;
}
/**
 * The findings in scope, in ledger order, each with its latest-finding key and the times of the ingestions
 * that observed it. Scope does not depend on time, so one list serves every trend point.
 */
function scopedEntries(state, filters, times = observationTimes(state)) {
  return state.findings
    .filter(finding => matchesScope(finding.provenance, filters))
    .map(finding => ({
      finding,
      key: `${finding.lineageId}|${finding.provenance.branch}`,
      times: [...new Set(finding.observationIds)].flatMap(id => times.get(id) || []),
    }));
}
/** The latest observation at or before `at`; -Infinity when there is none. */
function latestTime(times, at) {
  if (times.length === 1) return times[0] <= at ? Math.max(times[0]) : -Infinity;
  return Math.max(...times.filter(time => time <= at));
}
/** The latest finding per lineage and branch at `at`: the later one in ledger order wins a tie (<=). */
function latestWinners(entries, at) {
  const latest = new Map();
  for (const { finding, key, times } of entries) {
    if (!(finding.firstObservedAt <= at)) continue;
    const time = latestTime(times, at);
    if (!latest.has(key) || latest.get(key).observedAt <= time)
      latest.set(key, { finding, observedAt: time });
  }
  return [...latest.values()];
}
function latestFindings(
  state,
  filters = {},
  at = Infinity,
  entries = scopedEntries(state, filters),
) {
  return latestWinners(entries, at).map(({ finding, observedAt }) => ({
    ...finding,
    ...observedSeverity(finding, at),
    disposition: effectiveDisposition(finding, at),
    observedAt,
  }));
}
/** decisionsUnread: how many findings are in no count of open or closed ones, when there are any. */
function summarize(findings) {
  const open = findings.filter(
    finding => !['FALSE POSITIVE', 'REMEDIATED', NOT_READ].includes(finding.disposition),
  );
  const unread = findings.filter(finding => finding.disposition === NOT_READ).length;
  return {
    ...(unread ? { decisionsUnread: unread } : {}),
    findings: findings.length,
    open: open.length,
    critical: open.filter(finding => finding.severity === 'CRITICAL').length,
    high: open.filter(finding => finding.severity === 'HIGH').length,
    medium: open.filter(finding => finding.severity === 'MEDIUM').length,
    verifiedRemediated: findings.filter(finding => finding.disposition === 'REMEDIATED').length,
    falsePositives: findings.filter(finding => finding.disposition === 'FALSE POSITIVE').length,
    unknownSeverity: open.filter(finding => ['UNKNOWN', 'UNSPECIFIED'].includes(finding.severity))
      .length,
    openRiskPoints: open.reduce((sum, finding) => sum + WEIGHTS[finding.severity], 0),
  };
}
/** Each scanned repository, with one summary per branch from its latest scan and current findings. */
function repositorySummaries(ingestions, findings) {
  const repositories = [];
  for (const id of new Set(ingestions.map(item => item.provenance.repo.id))) {
    const records = ingestions.filter(item => item.provenance.repo.id === id);
    repositories.push({
      repo: records[0].provenance.repo,
      branches: [...new Set(records.map(item => item.provenance.branch))].map(branch => {
        const scans = records
          .filter(item => item.provenance.branch === branch)
          .sort((a, b) => a.observedAt - b.observedAt);
        const current = findings.filter(
          item => item.provenance.repo.id === id && item.provenance.branch === branch,
        );
        return {
          branch,
          commits: [...new Set(scans.map(item => item.provenance.commit))],
          ...summarize(current),
          coverage: scans.at(-1).coverage,
          lastObservedAt: scans.at(-1).observedAt,
          notReobserved: current.filter(item => item.observedAt < scans.at(-1).observedAt).length,
        };
      }),
    });
  }
  return repositories;
}
/** One point per scan or review time, ascending, each with the latest findings and scan coverage then. */
function trendPoints(entries, ingestions, selected) {
  const eventTimes = [
    ...new Set([
      ...ingestions.map(item => item.observedAt),
      ...selected.flatMap(item => item.reviewHistory.map(event => event.at)),
    ]),
  ].sort((a, b) => a - b);
  // A stable sort once: the last scan at or before each point is the last one in this order.
  const chronological = [...ingestions].sort((a, b) => a.observedAt - b.observedAt);
  return eventTimes.map(at => {
    const recent = chronological.findLast(item => item.observedAt <= at);
    // summarize() reads only the severity and disposition of each latest finding.
    const states = latestWinners(entries, at).map(({ finding }) => ({
      severity: observedSeverity(finding, at).severity,
      disposition: effectiveDisposition(finding, at),
    }));
    return {
      at,
      ...summarize(states),
      coverage: recent?.coverage.status || 'unknown',
      resolutionPolicy:
        'An evidence-backed remediation or false-positive decision closes a finding. Absence is unknown; false positives are not counted as verified fixes.',
    };
  });
}
/**
 * The chains of the selected repository whose contributors are all selected, each marked current,
 * historical or needing reassessment, or that the decisions on a contributor could not be read. A chain is
 * shown only through its own repository, by matchesScope, the scope rule of the findings and scans.
 */
function assessComposites(state, filters, selected, times) {
  const findingById = new Map();
  for (const finding of state.findings)
    if (!findingById.has(finding.id)) findingById.set(finding.id, finding);
  const ids = new Set(selected.map(item => item.id));
  // Selecting an older revision must not promote a historical chain back to current.
  const currentIds = new Set(
    latestFindings(
      state,
      { repoId: filters.repoId, branch: filters.branch },
      Infinity,
      scopedEntries(state, { repoId: filters.repoId, branch: filters.branch }, times),
    ).map(item => item.id),
  );
  return state.composites
    .filter(
      item =>
        matchesScope(item.provenance, { repoId: filters.repoId }) &&
        item.contributors.every(node => ids.has(node.findingId)),
    )
    .map(item => {
      const has = test =>
        item.contributors.some(node => test(node, findingById.get(node.findingId)));
      let assessmentStatus = 'current';
      if (has((_node, finding) => finding?.decisionUnread)) assessmentStatus = 'decisions-not-read';
      else if (has((node, finding) => finding?.reviewHistory.at(-1)?.id !== node.reviewId))
        assessmentStatus = 'needs-reassessment';
      else if (has(node => !currentIds.has(node.findingId)))
        assessmentStatus = 'historical-revision';
      return { ...item, assessmentStatus };
    });
}
/** Counts of the current chains only; the highest priority is reported, never a sum. */
function summarizeChains(composites) {
  const activeChains = composites.filter(item => item.assessmentStatus === 'current');
  return {
    current: activeChains.length,
    criticalImpact: activeChains.filter(item => item.severity === 'CRITICAL').length,
    highImpact: activeChains.filter(item => item.severity === 'HIGH').length,
    provisional: activeChains.filter(item => item.riskAssessment?.provisional).length,
    maxContextualPriorityPoints: Math.max(
      0,
      ...activeChains.map(item => item.riskAssessment?.points || 0),
    ),
    countingPolicy:
      'Highest active chain priority is shown separately; chains and components are never summed together.',
  };
}
function overview(state, filters = {}) {
  const times = observationTimes(state);
  const entries = scopedEntries(state, filters, times);
  const selected = entries
    .filter(({ finding }) => finding.firstObservedAt <= Infinity)
    .map(({ finding }) => finding);
  const findings = latestFindings(state, filters, Infinity, entries);
  const ingestions = state.ingestions.filter(item => matchesScope(item.provenance, filters));
  const composites = assessComposites(state, filters, selected, times);
  return {
    summary: summarize(findings),
    repositories: repositorySummaries(ingestions, findings),
    findings,
    observations: ingestions.map(({ id, provenance, observedAt, coverage }) => ({
      id,
      provenance,
      observedAt,
      coverage,
    })),
    revisionFindings: selected.map(item => ({
      ...item,
      ...observedSeverity(item),
      disposition: effectiveDisposition(item),
    })),
    composites,
    chainSummary: summarizeChains(composites),
    trends: trendPoints(entries, ingestions, selected),
    riskModel: {
      label: 'Open finding priority points',
      weights: WEIGHTS,
      cvss: false,
      compositesAddedToStandaloneTotal: false,
    },
    limitations: [
      'Reported scanner evidence is unverified until reviewed.',
      'A scan missing a finding does not prove remediation.',
      'Unknown revisions remain isolated; cross-tool correlation requires explicit evidence links.',
      'Unknown severities are unscored, not evidence of low risk.',
      'Conflicting severity observations retain their history and use the highest recorded priority at each point in time.',
      'Composite impact is assessed separately; ordinal severities are never summed into a CVSS score.',
    ],
  };
}

module.exports = { overview, repositorySummaries, trendPoints, assessComposites, summarizeChains };
