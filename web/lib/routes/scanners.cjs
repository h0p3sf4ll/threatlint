'use strict';

/**
 * DefectDojo and SonarQube from the Workbench:
 *   GET/POST /api/scanners/:tool/settings   saved URL + token (shared with `threatlint dojo|sonar login`); the token is
 *                                           typed or read from Parameter Store (tokenParameter); GET never returns it
 *   POST     /api/scanners/:tool/resolve    post one reviewed finding's verdict, only with {confirm: true}; with the
 *                                           runId of the review set it was posted from, the set's log records it
 * :tool is "dojo" (DefectDojo) or "sonar" (SonarQube).
 */

const { handle, HttpError } = require('../http.cjs');
const scanners = require('../scanners.cjs');
const { secretFromBody } = require('../secret-source.cjs');

function registerScannerRoutes(app, { scannerBatch, scannerRuns, integrations = {} }) {
  const fetchImpl = integrations.fetchImpl || fetch;
  // A hosted profile worker refuses Parameter Store references (secret-source.cjs).
  const secrets = { readParameters: integrations.readParameters };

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
      // A token read from a Parameter Store reference (tokenParameter) counts as typed.
      const typed = ((await secretFromBody(body, 'token', secrets)) || '').trim();
      if (!String(body.url || '').trim() && !typed) {
        scanners.clearConfig(id);
        return scanners.publicConfig(id);
      }
      const url = scanners.validateBaseUrl(body.url, id);
      // An omitted token keeps the saved one, so the masked field can be left untouched.
      const token = typed || saved.token;
      if (!token) throw new HttpError(`Enter the ${scanners.tool(id).label} API token`);
      if (typed || url !== saved.url) {
        try {
          await scanners.validateToken(id, url, token, { fetchImpl });
        } catch (error) {
          // A network failure's own text (error.cause) never reaches the page.
          if (error.upstreamStatus === undefined && /request failed:/.test(error.message))
            throw new HttpError(
              `${scanners.tool(id).label} could not be reached. Check the URL and try again.`,
              502,
            );
          throw error;
        }
      }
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
