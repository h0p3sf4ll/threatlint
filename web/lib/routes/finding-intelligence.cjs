'use strict';

const { handle, HttpError } = require('../http.cjs');
const { ingestionFromReport, ingestionFromImport, text } = require('../finding-intelligence.cjs');
const { serviceNowPreview, developerRiskPreview } = require('../finding-intelligence-previews.cjs');
const {
  findingInWorkspace,
  compositeInWorkspace,
  contributorsInWorkspace,
  workspaceFindings,
} = require('../finding-intelligence-scope.cjs');

function registerFindingIntelligenceRoutes(app, { intelligence, store }) {
  function session(req) {
    const id = req.body?.sessionId || req.query?.sessionId;
    if (typeof id !== 'string' || !store.sessions.has(id))
      throw new HttpError('Select an existing workspace session', 404);
    return store.sessions.get(id);
  }
  function scope(req) {
    return {
      repoId: session(req).repoPath,
      branch: text(req.query?.branch, 'branch filter', 500),
      commit: text(req.query?.commit, 'commit filter', 200),
      contentDigest: text(req.query?.contentDigest, 'content digest filter', 200),
    };
  }
  function finding(req) {
    return findingInWorkspace(intelligence, req.params.id, () => session(req).repoPath);
  }
  function composite(req) {
    return compositeInWorkspace(intelligence, req.params.id, () => session(req).repoPath);
  }
  /**
   * Reads what an organization decided about the findings of the workspace, before they are shown. A page
   * that shows them also shows them orUnread: the evidence is on this computer.
   */
  async function refresh(req, options) {
    const selected = store.sessions.get(req.body?.sessionId || req.query?.sessionId);
    // Without a workspace the request is refused below, with the words of what it asked for.
    return selected ? intelligence.refresh({ repoId: selected.repoPath, ...options }) : null;
  }
  /** An overview, and with an organization open what is known of its decisions. */
  async function overview(req, filters) {
    const decisions = await refresh(req, { orUnread: true });
    return { ...intelligence.overview(filters()), ...(decisions ? { decisions } : {}) };
  }
  /** work(req) once the decisions it shows, or rests on, are read. */
  const decided = (work, { orUnread = false, ...options } = {}) =>
    handle(async req => {
      await refresh(req, { orUnread });
      return work(req);
    }, options);
  app.get(
    '/api/intelligence/overview',
    handle(req => overview(req, () => scope(req))),
  );
  app.get(
    '/api/intelligence/findings/:id',
    decided(req => finding(req), { orUnread: true }),
  );
  app.post(
    '/api/intelligence/sync',
    handle(async req => {
      const selected = session(req);
      const results = [],
        errors = [];
      for (const report of selected.reports || []) {
        try {
          results.push(intelligence.ingest(ingestionFromReport(report, selected)));
        } catch (error) {
          errors.push({ reportId: report.id, error: error.message });
        }
      }
      return {
        imported: results.filter(item => !item.duplicate).length,
        duplicates: results.filter(item => item.duplicate).length,
        errors,
        overview: await overview(req, () => ({ repoId: selected.repoPath })),
      };
    }),
  );
  app.post(
    '/api/intelligence/ingestions',
    handle(
      req => {
        const selected = session(req);
        return intelligence.ingest(ingestionFromImport(req.body, selected));
      },
      { status: 201 },
    ),
  );
  app.post(
    '/api/intelligence/findings/:id/reviews',
    handle(req => intelligence.review(finding(req).id, req.body)),
  );
  app.post(
    '/api/intelligence/findings/resolve',
    handle(async req => {
      const selected = session(req);
      if (req.body?.confirm !== true)
        throw new HttpError('Confirm resolution of the selected findings');
      const ids = req.body?.findingIds;
      if (!Array.isArray(ids) || !ids.length || ids.length > 100)
        throw new HttpError('Select between 1 and 100 findings');
      for (const id of ids) findingInWorkspace(intelligence, id, () => selected.repoPath);
      return { resolved: await intelligence.resolveMany(ids, req.body?.review) };
    }),
  );
  app.post(
    '/api/intelligence/composites',
    decided(
      req => {
        const selected = session(req);
        for (const node of req.body?.contributors || []) {
          findingInWorkspace(
            intelligence,
            node.findingId,
            () => selected.repoPath,
            'Contributing finding not found in this workspace',
          );
        }
        // A saved chain with the same id is returned as stored, so it and its contributors are checked as a
        // read checks them.
        return contributorsInWorkspace(
          intelligence,
          intelligence.correlate(req.body),
          () => selected.repoPath,
        );
      },
      { status: 201 },
    ),
  );
  // A read and a preview both pass the chain through contributorsInWorkspace, as MCP get_composite does,
  // so a hand-edited chain never returns another workspace's finding or one the ledger lacks.
  app.get(
    '/api/intelligence/composites/:id',
    decided(req =>
      contributorsInWorkspace(intelligence, composite(req), () => session(req).repoPath),
    ),
  );
  app.post(
    '/api/intelligence/composites/:id/servicenow-preview',
    decided(req =>
      serviceNowPreview(
        contributorsInWorkspace(intelligence, composite(req), () => session(req).repoPath),
        intelligence.snapshot().findings,
      ),
    ),
  );
  app.post(
    '/api/intelligence/developer-risk-preview',
    decided(req => {
      const selected = session(req);
      return developerRiskPreview(workspaceFindings(intelligence, selected.repoPath), req.body);
    }),
  );
}
module.exports = { registerFindingIntelligenceRoutes };
