'use strict';

/**
 * DefectDojo and SonarQube from the Workbench:
 *   GET/POST /api/scanners/:tool/settings   saved URL + token; GET never returns the token. SonarQube's is shared with
 *                                           `threatlint sonar login`; DefectDojo's is the encrypted Settings row of
 *                                           the Issue-management registry (scanners.cjs), and an empty save
 *                                           soft-deletes it
 *   POST     /api/scanners/:tool/resolve    post one reviewed finding's verdict, only with {confirm: true}; with the
 *                                           runId of the review set it was posted from, the set's log records it
 * :tool is "dojo" (DefectDojo) or "sonar" (SonarQube).
 */

const { handle, HttpError } = require('../http.cjs');
const scanners = require('../scanners.cjs');

function registerScannerRoutes(app, { scannerBatch, scannerRuns, integrations = {} }) {
  const fetchImpl = integrations.fetchImpl || fetch;

  app.get(
    '/api/scanners',
    handle(() => Object.keys(scanners.TOOLS).map(id => scanners.publicConfig(id))),
  );
  app.get(
    '/api/scanners/:tool/settings',
    handle(req => scanners.publicConfig(scanners.tool(req.params.tool).id)),
  );
  app.post(
    '/api/scanners/:tool/settings',
    handle(async req => {
      const id = scanners.tool(req.params.tool).id;
      const body = req.body || {};
      const saved = scanners.readConfig(id);
      const typed = typeof body.token === 'string' ? body.token.trim() : '';
      if (!String(body.url || '').trim() && !typed) {
        scanners.clearConfig(id);
        return scanners.publicConfig(id);
      }
      const url = scanners.validateBaseUrl(body.url, id);
      // An omitted token keeps the saved one, so the masked field can be left untouched.
      const token = typed || saved.token;
      if (!token) throw new HttpError(`Enter the ${scanners.tool(id).label} API token`);
      if (typed || url !== saved.url) await scanners.validateToken(id, url, token, { fetchImpl });
      scanners.writeConfig(id, { url, token });
      return scanners.publicConfig(id);
    }),
  );
  app.post(
    '/api/scanners/:tool/resolve',
    handle(async req => {
      const tool = scanners.tool(req.params.tool).id,
        body = req.body || {};
      const result = await scannerBatch.resolve(tool, body);
      // Posted from a review set's view: the set's log says so, so every page showing the set, and every replay of
      // it, shows the finding posted and offers Post no more. `recorded` is false when the set is gone.
      const recorded =
        body.runId !== undefined &&
        scannerRuns.posted(body.runId, {
          tool,
          reference: result.reference,
          reportId: body.reportId,
          lines: result.lines,
        });
      return { ...result, recorded };
    }),
  );
}

module.exports = { registerScannerRoutes };
