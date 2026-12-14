'use strict';

const {
  libraryScope,
  parseReportFilters,
  parseFindingFilters,
  reportIdOf,
  formatOf,
  FORMAT_NAMES,
} = require('../data/library-model.cjs');

const UNAVAILABLE =
  'The report library is unavailable right now. Try again shortly; if it keeps failing, ask the administrator to check the library database.';

/** Answers an error: a 4xx with its own message and code, anything else as library_unavailable. */
function failure(res, error, log) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const status = Number.isInteger(error?.status) ? error.status : 0;
  if (status >= 400 && status < 500) {
    res.status(status).json({
      error: error.message,
      ...(typeof error.code === 'string' ? { code: error.code } : {}),
    });
    return;
  }
  log(`Report library: a request failed: ${error?.message || error}`);
  res.status(503).json({ error: UNAVAILABLE, code: 'library_unavailable' });
}

/**
 * The shared report library's browser routes, served by the gateway for every signed-in member:
 *
 *   GET    /api/library/reports            LibraryReport list (filters q, source, agent, mine; paged),
 *                                           plus unpublished: the viewer's own reports the library
 *                                           refused or could not copy ([{ id, title, reason }], <= 20)
 *   GET    /api/library/findings           LibraryFinding list (q, severity, disposition, source, report, mine)
 *   GET    /api/library/facets             counts for the filters
 *   GET    /api/library/reports/:id        the reader payload (markdown, findings with bodies)
 *   GET    /api/library/reports/:id/:format   md, pdf or docx download
 *   DELETE /api/library/reports/:id        the owner, or a member who can manage findings
 *   *      /api/library/*                  404: the worker's own local library is never reached
 *
 * Registered after the gateway's session and role gate (GET needs read, DELETE review) and before the
 * worker proxy. Scope and owner come only from req.threatlintSession.user. No body is parsed. A list
 * answer first syncs the member's running worker (bounded; never starts one). A request that names a
 * report the library does not hold yet (findings?report=<id>, the reader) syncs it urgently: a report
 * that was just saved, for example by a scan import, is published before the answer when it can be.
 * A delete lets members over a quota of that library publish again.
 */
function registerLibraryRoutes(
  app,
  { library, sync, access, log = message => console.error(message) },
) {
  const route = work => (req, res) => {
    Promise.resolve()
      .then(() => work(req, res))
      .catch(error => failure(res, error, log));
  };
  const viewer = req => {
    const user = req.threatlintSession.user;
    return { user, scope: libraryScope(user) };
  };
  /** Syncs the member's worker first, urgently when reportId names a report the library lacks. */
  const refreshFor = async (user, scope, reportId = '') => {
    const urgent = Boolean(reportId) && !(await library.exists(scope, reportId));
    await sync.refresh(user, { urgent });
  };
  const unpublished = user =>
    typeof sync.unpublished === 'function' ? sync.unpublished(user) : [];

  app.get(
    '/api/library/reports',
    route(async (req, res) => {
      const filters = parseReportFilters(req.query);
      const { user, scope } = viewer(req);
      await sync.refresh(user);
      res.json({
        ...(await library.list(scope, user.id, filters)),
        unpublished: unpublished(user),
      });
    }),
  );
  app.get(
    '/api/library/findings',
    route(async (req, res) => {
      const filters = parseFindingFilters(req.query);
      const { user, scope } = viewer(req);
      await refreshFor(user, scope, filters.report);
      res.json(await library.findings(scope, user.id, filters));
    }),
  );
  app.get(
    '/api/library/facets',
    route(async (req, res) => {
      const { user, scope } = viewer(req);
      await sync.refresh(user);
      res.json(await library.facets(scope, user.id));
    }),
  );
  app.get(
    '/api/library/reports/:id',
    route(async (req, res) => {
      const id = reportIdOf(req.params.id);
      const { user, scope } = viewer(req);
      let report = await library.get(scope, id, user.id);
      if (!report) {
        // Perhaps just saved in the member's own worker and not synced yet.
        await sync.refresh(user, { urgent: true });
        report = await library.get(scope, id, user.id);
      }
      if (!report) return res.status(404).json({ error: 'Report not found in the library' });
      res.json(report);
    }),
  );
  app.get(
    '/api/library/reports/:id/:format',
    route(async (req, res) => {
      const id = reportIdOf(req.params.id);
      const format = formatOf(req.params.format);
      const { scope } = viewer(req);
      const file = await library.artifact(scope, id, format);
      if (!file) {
        if (!(await library.exists(scope, id)))
          return res.status(404).json({ error: 'Report not found in the library' });
        return res
          .status(404)
          .json({ error: `This report has no ${FORMAT_NAMES[format]} version` });
      }
      // The type is the gateway's own for the format, never a worker's; nosniff is set for every reply.
      res.attachment(file.filename);
      res.type(file.contentType);
      res.send(file.content);
    }),
  );
  app.delete(
    '/api/library/reports/:id',
    route(async (req, res) => {
      const id = reportIdOf(req.params.id);
      const { user, scope } = viewer(req);
      const { permissions } = access.permissionsFor(user);
      const removed = await library.remove(scope, id, {
        id: user.id,
        manageFindings: permissions.manageFindings === true,
      });
      if (!removed) return res.status(404).json({ error: 'Report not found in the library' });
      // The owner's own worker copy goes too (best effort, only when that worker is running).
      if (removed.ownerId === user.id) sync.deleteLocal(user, id);
      sync.released?.(scope);
      res.json({ ok: true });
    }),
  );
  app.use('/api/library', (_req, res) =>
    res.status(404).json({ error: 'Unknown report library request' }),
  );
}

module.exports = { registerLibraryRoutes };
