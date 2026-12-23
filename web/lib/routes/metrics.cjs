'use strict';

/**
 * Metrics, dashboards and defect tracker snapshots.
 *
 * registerOrganizationMetricsRoutes(app, { organizationFor }) answers them while an organization is
 * open, and only from what the organization has:
 *   organizationFor(req)  the open organization's data of that request's person, as
 *                         organization-data/index.cjs of() answers it, or null with none open. May be
 *                         async, and may throw an HttpError
 * With none open every one of these routes passes the request on (next()): on the desktop to
 * registerMetricsRoutes below, the person's own work on this computer, and in the web gateway to the
 * person's worker. So neither ever answers for the other.
 *
 * - A request may name the organization its page shows, organization=<id> or none in the query. When
 *   that is not what is open (any more), it is 409 organization_changed. Every answer with numbers names whose they are,
 *   the export in its file name.
 * - Numbers come with change, the library's change number they were counted at, and, when the project
 *   cannot be reached to ask for newer ones, with completeAt, when they were complete last (ms).
 * - What an organization does not have yet, the findings of trackers, runtime scans and dashboards of
 *   its own, is told as not yet available: never as zero, and never as the person's own.
 * - GET /api/organization/changes tells its change numbers (nulls with none open); it writes nothing.
 */

const fs = require('node:fs');
const path = require('node:path');
const { AGENTS } = require('../agents.cjs');
const {
  collectFacts,
  aggregate,
  matrix,
  overview,
  DIMENSIONS,
  METRICS,
  CHARTS,
  DEFAULT_DASHBOARD,
} = require('../metrics.cjs');
const { SOURCE_META, avitMetricsItems } = require('../tracker-metrics.cjs');
const servicenow = require('../servicenow.cjs');
const issueTrackers = require('../ticket-ingestion.cjs');
const defectdojo = require('../defectdojo-metrics.cjs');
const { handle, sendError, HttpError } = require('../http.cjs');
const { writeFileAtomic } = require('../atomic-file.cjs');
const { organizationChanged } = require('../organization-data/refusals.cjs');

const CSV_COLUMNS = [
  'timestamp',
  'source',
  'workspace',
  'agentId',
  'category',
  'findingType',
  'findingId',
  'title',
  'severity',
  'confidence',
  'disposition',
  'hasEvidence',
];
const TRACKER_SYNC_TIMEOUT_MS = 180_000;

// Leading = + - @ would make a spreadsheet evaluate the cell as a formula.
function csvCell(value) {
  const text = String(value ?? '').replaceAll('"', '""');
  return /^[=+\-@\t\r]/.test(text) ? `"'${text}"` : `"${text}"`;
}

const SOURCE_IDS = new Set(['all', 'report', 'runtime', ...Object.keys(SOURCE_META)]);
/** The chosen sources, 'all' or their ids, of a list or of the query's text. */
function source(value) {
  const selected = Array.isArray(value)
    ? value
    : typeof value === 'string' && value
      ? value.split(',')
      : ['all'];
  if (!selected.length || selected.some(id => !SOURCE_IDS.has(id)))
    throw new HttpError('Unknown metrics source');
  return selected.includes('all') ? 'all' : selected;
}

/** A widget's request: the sources it chose, and count(facts, { locale }) for what it shows of them. */
function chartOf({ chart, metric, groupBy, columns, filters }) {
  const { source: named, ...rest } = filters || {};
  return {
    chosen: source(named),
    count: (facts, { locale } = {}) =>
      chart === 'heatmap'
        ? matrix(facts, { rows: groupBy, columns, filters: rest })
        : aggregate(facts, { metric, groupBy: groupBy || null, filters: rest, locale }),
  };
}

function sendCsv(res, facts, filename) {
  const rows = facts
    .filter(fact => !fact.empty)
    .map(fact =>
      CSV_COLUMNS.map(column =>
        csvCell(column === 'timestamp' ? new Date(fact.timestamp).toISOString() : fact[column]),
      ).join(','),
    );
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.send([CSV_COLUMNS.join(','), ...rows].join('\n'));
}

const refusal = (message, code) => Object.assign(new HttpError(message, 409), { code });
const notYet = name => `Not yet available in ${name}.`;
/** An organization's rows have one order on every computer, whatever its language. */
const ONE_ORDER = Object.freeze({ locale: 'en' });
/** name as a part of a file name that every header and disk takes; the id when nothing is left of it. */
const inFileName = ({ id, name }) =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '') || id;

function registerOrganizationMetricsRoutes(app, { organizationFor }) {
  /** The open organization of the request, or null; 409 when its page shows another one, or none. */
  async function openFor(req) {
    const open = (await organizationFor(req)) ?? null;
    const named = req.query.organization;
    if (named !== undefined && named !== (open?.id ?? 'none')) throw organizationChanged();
    return open;
  }

  /** work(open, req, res) with an organization open; else the request goes on. */
  const inOrganization =
    (work, options = {}) =>
    async (req, res, next) => {
      let open;
      try {
        open = await openFor(req);
      } catch (error) {
        return sendError(res, error);
      }
      if (!open) return next();
      return handle(() => work(open, req, res), options)(req, res);
    };

  const whose = ({ id, name }) => ({ organization: { id, name } });

  /** The facts to count, and what an answer says about them. Every report has the source 'report'. */
  async function numbersOf(open, chosen) {
    // First, so that a page without a connection says that, whatever sources were chosen on it.
    const { facts, change, at, current } = await open.metricFacts();
    if (chosen !== 'all' && chosen.some(id => id !== 'report'))
      throw refusal(notYet(open.name), 'not_yet_available');
    const about = { ...whose(open), change, ...(current ? {} : { completeAt: at }) };
    return { facts, about };
  }

  const later = ({ name }, id, { label, kind }) => ({
    id,
    label,
    kind,
    available: false,
    connected: false,
    status: 'not-yet-available',
    description: notYet(name),
    count: null,
    lastSyncedAt: null,
  });
  const trackersOf = open => Object.entries(SOURCE_META).map(([id, meta]) => later(open, id, meta));
  const counted = (id, label, kind, count) => ({
    id,
    label,
    kind,
    available: true,
    connected: true,
    status: 'ready',
    count,
    lastSyncedAt: null,
  });

  app.get(
    '/api/organization/changes',
    inOrganization(async open => ({ ...whose(open), changes: await open.changes() })),
    (_req, res) => res.json({ organization: null, changes: null }),
  );

  app.get(
    '/api/metrics/sources',
    inOrganization(async open => {
      const { facts, about } = await numbersOf(open, 'all');
      const count = facts.filter(fact => !fact.empty).length;
      return {
        ...about,
        selected: 'all',
        sources: [
          counted('all', 'All sources', 'aggregate', count),
          counted('report', 'Threatlint reports', 'library', count),
          later(open, 'runtime', { label: 'Runtime scans', kind: 'library' }),
          ...trackersOf(open),
        ],
      };
    }),
  );
  app.get(
    ['/api/trackers', '/api/metrics/trackers'],
    inOrganization(open => ({ ...whose(open), trackers: trackersOf(open) })),
  );
  const noTrackers = inOrganization(({ name }) => {
    throw refusal(
      `The findings of defect trackers are not yet available in ${name}. What you synced before is there when no organization is open.`,
      'not_yet_available',
    );
  });
  app.get('/api/trackers/servicenow-avit/aggregate', noTrackers);
  app.post('/api/trackers/servicenow-avit/aggregate', noTrackers);
  app.post('/api/trackers/:id/sync', noTrackers);

  app.get(
    '/api/metrics/overview',
    inOrganization(async (open, req) => {
      const { facts, about } = await numbersOf(open, source(req.query.source));
      const repositories = new Set(facts.map(fact => fact.workspace));
      return { ...about, ...overview(facts, repositories, ONE_ORDER), runtimeScans: null };
    }),
  );
  app.post(
    '/api/metrics/query',
    inOrganization(
      async (open, req) => {
        const { chosen, count } = chartOf(req.body || {});
        const { facts, about } = await numbersOf(open, chosen);
        return { ...about, ...count(facts, ONE_ORDER) };
      },
      { fallback: 'Invalid metric query' },
    ),
  );
  app.get(
    '/api/metrics/export',
    inOrganization(async (open, req, res) => {
      const { facts, about } = await numbersOf(open, source(req.query.source));
      const asOf = about.completeAt
        ? `-as-of-${new Date(about.completeAt).toISOString().slice(0, 16).replace(':', '')}Z`
        : '';
      sendCsv(res, facts, `threatlint-findings-${inFileName(open)}${asOf}.csv`);
    }),
  );

  app.get(
    '/api/dashboards',
    inOrganization(() => [DEFAULT_DASHBOARD]),
  );
  const noDashboards = inOrganization(({ name }) => {
    throw refusal(
      `Dashboards of your own are not yet available in ${name}. The ones you made stay on this computer and are there when no organization is open.`,
      'not_yet_available',
    );
  });
  app.post('/api/dashboards', noDashboards);
  app.put('/api/dashboards/:id', noDashboards);
  app.delete('/api/dashboards/:id', noDashboards);
}

function registerMetricsRoutes(
  app,
  {
    store,
    history,
    dashboards,
    trackerMetrics,
    avitAggregate,
    integrations = {},
    trackerConnections,
  },
) {
  const facts = () =>
    collectFacts({
      sessions: store.sessions,
      runtimeScans: history.finished(),
      agents: AGENTS,
      trackerFacts: trackerMetrics.facts(),
    });
  const selectedFacts = selected =>
    selected === 'all' ? facts() : facts().filter(item => selected.includes(item.source));
  const preferencesFile = store.directory && path.join(store.directory, 'metrics-preferences.json');
  let preferredSources = 'all';
  try {
    if (preferencesFile)
      preferredSources = source(JSON.parse(fs.readFileSync(preferencesFile, 'utf8')).sources);
  } catch {
    /* Default to all sources. */
  }
  app.get(
    '/api/metrics/preferences',
    handle(() => ({ sources: preferredSources === 'all' ? ['all'] : preferredSources })),
  );
  app.post(
    '/api/metrics/preferences',
    handle(req => {
      const next = source(req.body?.sources);
      if (preferencesFile) {
        fs.mkdirSync(store.directory, { recursive: true, mode: 0o700 });
        writeFileAtomic(
          preferencesFile,
          JSON.stringify({ sources: next === 'all' ? ['all'] : next }),
          { ifModeRefused: 'continue' },
        );
      }
      preferredSources = next;
      return { sources: next === 'all' ? ['all'] : next };
    }),
  );
  const connected = async id => {
    if (id === 'servicenow-avit') {
      try {
        servicenow.validateCredentials({});
        return true;
      } catch {
        return false;
      }
    }
    if (Object.hasOwn(issueTrackers.LABELS, id))
      return issueTrackers.isConnected(id, trackerConnections);
    return !!(await defectdojo.connectionStatus()).connected;
  };
  const tracker = async id => {
    const snapshot = trackerMetrics.snapshot(id);
    const isConnected = await connected(id);
    return {
      id,
      label: SOURCE_META[id].label,
      kind: SOURCE_META[id].kind,
      available: true,
      connected: isConnected,
      status: !isConnected ? 'not-connected' : snapshot ? 'synced' : 'not-synced',
      count: snapshot?.items.length || 0,
      lastSyncedAt: snapshot?.lastSyncedAt || null,
      createdThrough: snapshot?.createdThrough || null,
      scope: snapshot?.scope || null,
    };
  };
  const trackers = async () => ({
    trackers: await Promise.all(Object.keys(SOURCE_META).map(tracker)),
  });
  const inFlight = new Map();
  let aggregateInFlight = null;
  async function loadAvitAggregate(filters) {
    if (aggregateInFlight) throw new HttpError('An AVIT summary is already loading', 409);
    const run = (async () => {
      const selected = servicenow.validateAggregateFilters(filters);
      const credentials = servicenow.validateCredentials({});
      const signal = AbortSignal.timeout(300_000);
      try {
        const summary = await servicenow.fetchAvitAggregate(credentials, {
          filters: selected,
          fetchImpl: integrations.fetchImpl || fetch,
          signal,
        });
        if (signal.aborted)
          throw new HttpError('AVIT summary timed out; previous summary preserved', 504);
        return avitAggregate.replace(summary);
      } catch (error) {
        if (signal.aborted)
          throw new HttpError('AVIT summary timed out; previous summary preserved', 504);
        throw error;
      }
    })();
    aggregateInFlight = run;
    try {
      return await run;
    } finally {
      aggregateInFlight = null;
    }
  }
  async function sync(id, requestedScope) {
    if (!SOURCE_META[id]) throw new HttpError('Unknown defect tracker', 404);
    if (inFlight.has(id)) return inFlight.get(id);
    const run = (async () => {
      const timeoutMs =
        Number.isInteger(integrations.trackerSyncTimeoutMs) && integrations.trackerSyncTimeoutMs > 0
          ? integrations.trackerSyncTimeoutMs
          : TRACKER_SYNC_TIMEOUT_MS;
      const signal = AbortSignal.timeout(timeoutMs);
      try {
        let items,
          createdThrough = null,
          scope = null;
        if (id === 'servicenow-avit') {
          scope = servicenow.validateMetricsScope(requestedScope);
          const credentials = servicenow.validateCredentials({});
          const result = await servicenow.fetchAvitMetrics(credentials, {
            scope,
            fetchImpl: integrations.fetchImpl || fetch,
            signal,
          });
          items = avitMetricsItems(result.items);
          createdThrough = result.createdThrough;
        } else if (Object.hasOwn(issueTrackers.LABELS, id)) {
          items = await issueTrackers.fetchItems(id, {
            connections: trackerConnections,
            fetchImpl: integrations.fetchImpl || fetch,
            signal,
          });
        } else {
          if (!(await defectdojo.connectionStatus()).connected)
            throw new HttpError('Connect DefectDojo in Settings before syncing metrics', 412);
          items = (
            await defectdojo.fetchMetrics({ fetchImpl: integrations.fetchImpl || fetch, signal })
          ).items;
        }
        if (signal.aborted)
          throw new HttpError('Tracker metrics sync timed out; previous snapshot preserved', 504);
        return trackerMetrics.replace(id, items, { createdThrough, scope });
      } catch (error) {
        if (signal.aborted)
          throw new HttpError('Tracker metrics sync timed out; previous snapshot preserved', 504);
        throw error;
      }
    })();
    inFlight.set(id, run);
    try {
      return await run;
    } finally {
      inFlight.delete(id);
    }
  }

  app.get('/api/metrics/schema', (_req, res) =>
    res.json({ dimensions: DIMENSIONS, metrics: METRICS, charts: CHARTS }),
  );
  app.get(
    '/api/metrics/sources',
    handle(async () => {
      const all = facts();
      const trackerSources = await Promise.all(Object.keys(SOURCE_META).map(tracker));
      return {
        selected: 'all',
        sources: [
          {
            id: 'all',
            label: 'All sources',
            kind: 'aggregate',
            available: true,
            connected: true,
            status: 'ready',
            count: all.filter(item => !item.empty).length,
            lastSyncedAt: null,
          },
          ...[
            ['report', 'Threatlint reports'],
            ['runtime', 'Runtime scans'],
          ].map(([id, label]) => ({
            id,
            label,
            kind: 'local',
            available: true,
            connected: true,
            status: 'ready',
            count: all.filter(item => item.source === id && !item.empty).length,
            lastSyncedAt: null,
          })),
          ...trackerSources,
        ],
      };
    }),
  );
  app.get('/api/trackers', handle(trackers));
  app.get('/api/metrics/trackers', handle(trackers));
  app.get(
    '/api/trackers/servicenow-avit/aggregate',
    handle(() => ({ summary: avitAggregate.get() })),
  );
  app.post(
    '/api/trackers/servicenow-avit/aggregate',
    handle(req => loadAvitAggregate(req.body?.filters || {})),
  );
  app.post(
    '/api/trackers/servicenow-avit/items',
    handle(req =>
      servicenow.fetchAvitPage(servicenow.validateCredentials({}), {
        filters: req.body?.filters || {},
        offset: req.body?.offset ?? 0,
        fetchImpl: integrations.fetchImpl || fetch,
        signal: AbortSignal.timeout(300_000),
      }),
    ),
  );
  // Type-ahead suggestions for the organization / repository / branch / project filters (server-side group-by).
  app.get(
    '/api/trackers/servicenow-avit/context-values',
    handle(
      req => {
        const credentials = servicenow.validateCredentials({});
        const context = {};
        for (const name of ['scm', 'organization', 'project', 'repository', 'branch']) {
          if (typeof req.query[name] === 'string' && req.query[name])
            context[name] = req.query[name];
        }
        return servicenow.fetchAvitContextValues(credentials, {
          field: req.query.field,
          q: typeof req.query.q === 'string' ? req.query.q : '',
          context,
          fetchImpl: integrations.fetchImpl || fetch,
          signal: AbortSignal.timeout(15_000),
        });
      },
      { fallback: 'Suggestions unavailable' },
    ),
  );
  app.post(
    '/api/trackers/:id/sync',
    handle(req => sync(req.params.id, req.body?.scope)),
  );
  app.get(
    '/api/metrics/overview',
    handle(req => {
      const chosen = source(req.query.source);
      const selected = selectedFacts(chosen);
      const summary = overview(
        selected,
        chosen === 'all' || chosen.includes('report') ? store.sessions : new Map(),
      );
      if (chosen !== 'all' && !chosen.includes('report'))
        summary.workspaces = new Set(selected.map(item => item.workspace)).size;
      return summary;
    }),
  );
  app.post(
    '/api/metrics/query',
    handle(
      req => {
        const { chosen, count } = chartOf(req.body || {});
        return count(selectedFacts(chosen));
      },
      { fallback: 'Invalid metric query' },
    ),
  );
  app.get(
    '/api/metrics/export',
    handle((req, res) =>
      sendCsv(res, selectedFacts(source(req.query.source)), 'threatlint-findings.csv'),
    ),
  );

  app.get('/api/dashboards', (_req, res) => res.json(dashboards.list()));
  app.post(
    '/api/dashboards',
    handle(req => dashboards.save(req.body), { status: 201, fallback: 'Invalid dashboard' }),
  );
  app.put(
    '/api/dashboards/:id',
    handle(req => dashboards.save(req.body, req.params.id), { fallback: 'Invalid dashboard' }),
  );
  app.delete('/api/dashboards/:id', (req, res) =>
    res.status(dashboards.remove(req.params.id) ? 204 : 404).end(),
  );
}

module.exports = { registerMetricsRoutes, registerOrganizationMetricsRoutes, csvCell };
