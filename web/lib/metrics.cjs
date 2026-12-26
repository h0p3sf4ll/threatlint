'use strict';

/**
 * Metrics and dashboards over saved reports and runtime scans: the person's own (collectFacts), or an
 * organization's (organization-data/metric-facts.cjs). Both count by the same facts.
 *
 * collectFacts({ sessions, runtimeScans, agents }) -> flat finding facts, one per
 *   (report, finding), each { source, agentId, agentLabel, category, sessionId,
 *   workspace, timestamp, day, severity, confidence, disposition, findingId,
 *   title, fingerprint, hasEvidence, known, foundCount }.
 * reportFacts(report, { sessionId, workspace, agents }) -> the facts of one report, whatever its source.
 *   A finding's knownKey becomes known: what a known finding is told by in every report.
 * withFoundCounts(facts) -> the facts with foundCount, in how many of these reports the known finding is:
 *   1 the first time. null for one that cannot be told, such as a tracker's. Count over every report
 *   before any filter: a filter chooses findings and never changes how often each was found.
 * aggregate(facts, { metric, groupBy, filters, locale }) -> { rows: [{ key, value }] }. locale is the
 *   language that rows of the same value are sorted by; without one it is this computer's.
 * overview(facts, workspaces, { locale }) -> KPI summary used by the default dashboard. workspaces is the Map or
 *   Set of them, of which only the size counts.
 * createDashboardStore(directory) -> { list, get, save, remove } persisting
 *   user-defined dashboards as JSON (no report content is copied into them).
 */

const { findingType } = require('./finding-types.cjs');
const { canonicalAgentId } = require('./agents.cjs');
const model = require('./data/library-model.cjs');
const { isAvit, workspaceName } = require('./report-library.cjs');
const crypto = require('node:crypto');
const { writeFileAtomic } = require('./atomic-file.cjs');
const fs = require('node:fs');
const path = require('node:path');

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNSPECIFIED'];
const SEVERITY_WEIGHT = { CRITICAL: 10, HIGH: 6, MEDIUM: 3, LOW: 1, INFO: 0, UNSPECIFIED: 1 };
const DIMENSIONS = [
  'severity',
  'agent',
  'category',
  'workspace',
  'day',
  'week',
  'disposition',
  'confidence',
  'source',
  'rule',
  'findingType',
  'foundCount',
];
const METRICS = [
  'findings',
  'reports',
  'riskScore',
  'uniqueFindings',
  'foundCount',
  'foundAgain',
  'evidenceCoverage',
];
const CHARTS = ['kpi', 'bar', 'hbar', 'line', 'donut', 'table', 'heatmap'];

function isoDay(timestamp) {
  return new Date(timestamp).toISOString().slice(0, 10);
}
function isoWeek(timestamp) {
  const date = new Date(timestamp);
  date.setUTCHours(0, 0, 0, 0);
  date.setUTCDate(date.getUTCDate() - ((date.getUTCDay() + 6) % 7));
  return date.toISOString().slice(0, 10);
}

/** A report without findings is one empty fact, so that it still counts as a report. */
function reportFacts(report, { sessionId = null, workspace, agents = {} }) {
  // A stored report may name a retired agent id; facts carry the current one.
  const agentId = canonicalAgentId(report.agentId);
  const agent = agents[agentId];
  const base = {
    source: 'report',
    reportId: report.id,
    agentId,
    agentLabel: agent?.label || report.label || agentId,
    category: agent?.category || 'Analysis',
    sessionId,
    workspace,
    timestamp: report.timestamp,
    day: isoDay(report.timestamp),
    week: isoWeek(report.timestamp),
  };
  if (!report.findings?.length) return [{ ...base, empty: true }];
  return report.findings.map(finding => ({
    ...base,
    severity: finding.severity || 'UNSPECIFIED',
    confidence: finding.confidence || 'UNSPECIFIED',
    disposition: finding.disposition || 'OPEN',
    findingType: findingType(finding),
    findingId: finding.id,
    rule: finding.rule || finding.id.replace(/-\d+$/, ''),
    title: finding.title,
    fingerprint: finding.fingerprint || `${report.agentId}|${finding.id}`,
    hasEvidence: !!finding.evidence?.length,
    known: finding.knownKey || null,
    foundCount: null,
  }));
}

/** report with the knownKey of each finding, told as the report library tells them. */
function withKnownKeys(session, report) {
  // The library lists neither, so what they repeat was not found again.
  if (report.copyOf || isAvit(session, report) || !report.findings?.length) return report;
  const known = model.knownFindingKeys({
    workspace: model.displayWorkspace(workspaceName(session)),
    findings: report.findings.map((finding, index) => model.normalizeFinding(finding, index)),
  });
  return {
    ...report,
    findings: report.findings.map((finding, index) => ({ ...finding, knownKey: known[index] })),
  };
}

function withFoundCounts(facts) {
  const reports = new Map();
  for (const { known, reportId } of facts) {
    if (!known) continue;
    if (!reports.has(known)) reports.set(known, new Set());
    reports.get(known).add(reportId);
  }
  return facts.map(fact =>
    fact.known ? { ...fact, foundCount: reports.get(fact.known).size } : fact,
  );
}

function collectFacts({ sessions, runtimeScans = [], agents = {}, trackerFacts = [] }) {
  const facts = [];
  for (const session of sessions.values()) {
    const workspace = session.repoPath.split(/[\\/]/).filter(Boolean).at(-1) || session.repoPath;
    for (const report of session.reports) {
      // Made for an organization (report-writer.cjs): never among the person's own numbers.
      if (report.organization) continue;
      const known = withKnownKeys(session, report);
      for (const fact of reportFacts(known, { sessionId: session.id, workspace, agents }))
        facts.push(fact);
    }
  }
  for (const scan of runtimeScans) {
    const base = {
      source: 'runtime',
      reportId: scan.id,
      agentId: 'runtime-observer',
      agentLabel: 'Runtime observer',
      category: 'Runtime',
      sessionId: null,
      workspace: scan.target,
      timestamp: scan.startedAt,
      day: isoDay(scan.startedAt),
      week: isoWeek(scan.startedAt),
    };
    if (!scan.findings.length) {
      facts.push({ ...base, empty: true });
      continue;
    }
    for (const finding of scan.findings) {
      facts.push({
        ...base,
        severity: finding.severity,
        confidence: 'OBSERVED',
        disposition: 'OPEN',
        findingType: findingType(finding),
        findingId: finding.id,
        rule: finding.rule,
        title: finding.title,
        fingerprint: `${scan.target}|${finding.rule}|${finding.path}`,
        hasEvidence: true,
        known: `runtime\n${scan.target}\n${finding.rule}\n${finding.path}`,
        foundCount: null,
      });
    }
  }
  return withFoundCounts([...facts, ...trackerFacts]);
}

function matches(fact, filters = {}) {
  for (const [key, value] of Object.entries(filters)) {
    if (value === undefined || value === '' || (Array.isArray(value) && !value.length)) continue;
    if (key === 'since') {
      if (fact.timestamp < Date.parse(value)) return false;
      continue;
    }
    const actual = key === 'agent' ? fact.agentId : fact[key];
    // A saved dashboard may filter on a retired agent id.
    const wanted =
      key !== 'agent'
        ? value
        : Array.isArray(value)
          ? value.map(canonicalAgentId)
          : canonicalAgentId(value);
    if (Array.isArray(wanted) ? !wanted.includes(actual) : actual !== wanted) return false;
  }
  return true;
}

function keyOf(fact, dimension) {
  if (dimension === 'agent') return fact.agentLabel;
  return fact[dimension] ?? 'n/a';
}

function aggregate(
  facts,
  { metric = 'findings', groupBy = 'severity', filters = {}, locale } = {},
) {
  if (!METRICS.includes(metric)) throw new Error(`Unknown metric ${metric}`);
  if (groupBy && !DIMENSIONS.includes(groupBy)) throw new Error(`Unknown dimension ${groupBy}`);
  const selected = facts.filter(fact => matches(fact, filters));
  const groups = new Map();
  for (const fact of selected) {
    const key = groupBy ? keyOf(fact, groupBy) : 'total';
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(fact);
  }
  const value = items => {
    const findings = items.filter(fact => !fact.empty);
    switch (metric) {
      case 'findings':
        return findings.length;
      case 'reports':
        return new Set(
          items
            .filter(fact => fact.reportId && ['report', 'runtime'].includes(fact.source))
            .map(fact => fact.reportId),
        ).size;
      case 'riskScore':
        return findings
          .filter(
            fact =>
              fact.disposition !== 'FALSE POSITIVE' &&
              fact.disposition !== 'REMEDIATED' &&
              fact.disposition !== 'RESOLVED',
          )
          .reduce((sum, fact) => sum + SEVERITY_WEIGHT[fact.severity], 0);
      case 'uniqueFindings':
        return new Set(findings.map(fact => fact.fingerprint)).size;
      // The most often one of these findings was found.
      case 'foundCount':
        return findings.reduce((most, fact) => Math.max(most, fact.foundCount || 0), 0);
      // The known findings that more than one report has.
      case 'foundAgain':
        return new Set(findings.filter(fact => fact.foundCount > 1).map(fact => fact.known)).size;
      case 'evidenceCoverage':
        return findings.length
          ? Math.round((100 * findings.filter(fact => fact.hasEvidence).length) / findings.length)
          : 0;
      default:
        return 0;
    }
  };
  const byKey = (a, b) => a.key.localeCompare(b.key, locale);
  let rows = [...groups].map(([key, items]) => ({ key: String(key), value: value(items) }));
  if (groupBy === 'severity')
    rows.sort((a, b) => SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key));
  else if (groupBy === 'day' || groupBy === 'week') rows.sort(byKey);
  else if (groupBy === 'foundCount')
    rows.sort((a, b) => (Number(a.key) || Infinity) - (Number(b.key) || Infinity));
  else rows.sort((a, b) => b.value - a.value || byKey(a, b));
  if (groupBy === 'severity') rows = rows.filter(row => row.key !== 'n/a');
  return { metric, groupBy, rows, total: value(selected) };
}

/** Two-dimensional counts for heatmaps: rows x columns. */
function matrix(facts, { rows = 'agent', columns = 'severity', filters = {} } = {}) {
  if (!DIMENSIONS.includes(rows) || !DIMENSIONS.includes(columns))
    throw new Error('Unknown dimension');
  const cells = new Map();
  const rowKeys = new Set(),
    columnKeys = new Set();
  for (const fact of facts.filter(item => !item.empty && matches(item, filters))) {
    const row = keyOf(fact, rows),
      column = keyOf(fact, columns);
    rowKeys.add(row);
    columnKeys.add(column);
    cells.set(`${row}\u0000${column}`, (cells.get(`${row}\u0000${column}`) || 0) + 1);
  }
  const sortColumns =
    columns === 'severity'
      ? [...columnKeys].sort((a, b) => SEVERITY_ORDER.indexOf(a) - SEVERITY_ORDER.indexOf(b))
      : [...columnKeys].sort();
  return { rows: [...rowKeys].sort(), columns: sortColumns, cells: Object.fromEntries(cells) };
}

function overview(facts, workspaces, { locale } = {}) {
  const findings = facts.filter(fact => !fact.empty);
  const open = findings.filter(
    fact => !['FALSE POSITIVE', 'REMEDIATED', 'RESOLVED'].includes(fact.disposition),
  );
  const day = 24 * 60 * 60 * 1000;
  const recent = findings.filter(fact => fact.timestamp >= Date.now() - 7 * day).length;
  const previous = findings.filter(
    fact => fact.timestamp < Date.now() - 7 * day && fact.timestamp >= Date.now() - 14 * day,
  ).length;
  return {
    workspaces: workspaces.size,
    reports: new Set(facts.filter(fact => fact.source === 'report').map(fact => fact.reportId))
      .size,
    runtimeScans: new Set(
      facts.filter(fact => fact.source === 'runtime').map(fact => fact.reportId),
    ).size,
    findings: findings.length,
    open: open.length,
    critical: open.filter(fact => fact.severity === 'CRITICAL').length,
    high: open.filter(fact => fact.severity === 'HIGH').length,
    riskScore: open.reduce((sum, fact) => sum + SEVERITY_WEIGHT[fact.severity], 0),
    falsePositiveRate: findings.length
      ? Math.round(
          (100 * findings.filter(fact => fact.disposition === 'FALSE POSITIVE').length) /
            findings.length,
        )
      : 0,
    evidenceCoverage: findings.length
      ? Math.round((100 * findings.filter(fact => fact.hasEvidence).length) / findings.length)
      : 0,
    foundAgain: aggregate(facts, { metric: 'foundAgain', groupBy: null }).total,
    last7Days: recent,
    previous7Days: previous,
    topRules: aggregate(facts, { metric: 'findings', groupBy: 'rule', locale }).rows.slice(0, 5),
  };
}

const DEFAULT_DASHBOARD = Object.freeze({
  id: 'default',
  name: 'Security posture',
  builtIn: true,
  widgets: [
    {
      id: 'w1',
      title: 'Open risk score',
      chart: 'kpi',
      metric: 'riskScore',
      groupBy: null,
      size: 1,
    },
    { id: 'w2', title: 'Findings', chart: 'kpi', metric: 'findings', groupBy: null, size: 1 },
    {
      id: 'w3',
      title: 'Evidence coverage %',
      chart: 'kpi',
      metric: 'evidenceCoverage',
      groupBy: null,
      size: 1,
    },
    { id: 'w4', title: 'Reports & scans', chart: 'kpi', metric: 'reports', groupBy: null, size: 1 },
    {
      id: 'w5',
      title: 'Findings by severity',
      chart: 'donut',
      metric: 'findings',
      groupBy: 'severity',
      size: 2,
    },
    {
      id: 'w6',
      title: 'Findings over time',
      chart: 'line',
      metric: 'findings',
      groupBy: 'day',
      size: 2,
    },
    {
      id: 'w7',
      title: 'Risk by specialist or tracker',
      chart: 'hbar',
      metric: 'riskScore',
      groupBy: 'agent',
      size: 2,
    },
    {
      id: 'w8',
      title: 'Specialist / tracker × severity',
      chart: 'heatmap',
      metric: 'findings',
      groupBy: 'agent',
      columns: 'severity',
      size: 2,
    },
    {
      id: 'w10',
      title: 'Finding types',
      chart: 'hbar',
      metric: 'findings',
      groupBy: 'findingType',
      size: 4,
    },
    {
      id: 'w11',
      title: 'Times found, by scanner rule',
      chart: 'hbar',
      metric: 'foundCount',
      groupBy: 'rule',
      size: 2,
    },
    {
      id: 'w12',
      title: 'Findings by found count',
      chart: 'bar',
      metric: 'findings',
      groupBy: 'foundCount',
      size: 2,
    },
    {
      id: 'w9',
      title: 'Repository risk',
      chart: 'table',
      metric: 'riskScore',
      groupBy: 'workspace',
      size: 4,
    },
  ],
});

function validateDashboard(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new Error('A dashboard object is required');
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  if (!name || name.length > 80) throw new Error('Name the dashboard (1–80 characters)');
  if (!Array.isArray(input.widgets) || input.widgets.length > 24)
    throw new Error('A dashboard has at most 24 widgets');
  const widgets = input.widgets.map((widget, index) => {
    if (!widget || typeof widget !== 'object') throw new Error(`Widget ${index + 1} is invalid`);
    const title =
      typeof widget.title === 'string' && widget.title.trim()
        ? widget.title.trim().slice(0, 80)
        : `Widget ${index + 1}`;
    if (!CHARTS.includes(widget.chart)) throw new Error(`Widget ${index + 1}: unknown chart type`);
    if (!METRICS.includes(widget.metric)) throw new Error(`Widget ${index + 1}: unknown metric`);
    const groupBy = widget.chart === 'kpi' ? null : widget.groupBy;
    if (groupBy !== null && !DIMENSIONS.includes(groupBy))
      throw new Error(`Widget ${index + 1}: unknown dimension`);
    if (widget.chart === 'heatmap' && !DIMENSIONS.includes(widget.columns))
      throw new Error(`Widget ${index + 1}: choose heatmap columns`);
    const filters = {};
    for (const key of [
      'severity',
      'agent',
      'category',
      'workspace',
      'source',
      'disposition',
      'since',
    ]) {
      const value = widget.filters?.[key];
      if (value === undefined || value === '') continue;
      if (
        !(typeof value === 'string' && value.length <= 300) &&
        !(
          key === 'source' &&
          Array.isArray(value) &&
          value.length <= 10 &&
          value.every(id => typeof id === 'string' && id.length <= 100)
        )
      )
        throw new Error(`Widget ${index + 1}: invalid ${key} filter`);
      filters[key] = value;
    }
    return {
      id:
        typeof widget.id === 'string' && /^[\w-]{1,40}$/.test(widget.id)
          ? widget.id
          : `w${index + 1}`,
      title,
      chart: widget.chart,
      metric: widget.metric,
      groupBy,
      ...(widget.chart === 'heatmap' ? { columns: widget.columns } : {}),
      size: [1, 2, 4].includes(widget.size) ? widget.size : 2,
      filters,
    };
  });
  return { name, widgets };
}

function createDashboardStore(directory) {
  const file = directory ? path.join(directory, 'dashboards.json') : null;
  let dashboards = [];
  if (file && fs.existsSync(file)) {
    try {
      dashboards = JSON.parse(fs.readFileSync(file, 'utf8')).filter(item => item?.id && item?.name);
    } catch {
      dashboards = [];
    }
  }
  function persist() {
    if (!file) return;
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    writeFileAtomic(file, JSON.stringify(dashboards, null, 2), { ifModeRefused: 'continue' });
  }
  return {
    list: () => [DEFAULT_DASHBOARD, ...dashboards],
    get: id => (id === 'default' ? DEFAULT_DASHBOARD : dashboards.find(item => item.id === id)),
    save(input, id) {
      const valid = validateDashboard(input);
      if (id === 'default')
        throw new Error('The built-in dashboard is read-only. Duplicate it to customize');
      if (id) {
        const existing = dashboards.find(item => item.id === id);
        if (!existing) throw new Error('Dashboard not found');
        Object.assign(existing, valid, { updatedAt: Date.now() });
        persist();
        return existing;
      }
      if (dashboards.length >= 50) throw new Error('At most 50 custom dashboards');
      const dashboard = {
        id: crypto.randomUUID(),
        ...valid,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      };
      dashboards.push(dashboard);
      persist();
      return dashboard;
    },
    remove(id) {
      const before = dashboards.length;
      dashboards = dashboards.filter(item => item.id !== id);
      if (dashboards.length !== before) persist();
      return dashboards.length !== before;
    },
  };
}

module.exports = {
  reportFacts,
  withFoundCounts,
  collectFacts,
  aggregate,
  matrix,
  overview,
  createDashboardStore,
  validateDashboard,
  DEFAULT_DASHBOARD,
  DIMENSIONS,
  METRICS,
  CHARTS,
  SEVERITY_WEIGHT,
};
