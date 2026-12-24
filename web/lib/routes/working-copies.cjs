'use strict';

/**
 * Working on another member's report of the open organization (lib/working-copies.cjs):
 *
 *   POST /api/working-copies/:report   makes the copy, or answers the one there is: { organization,
 *                                      previewUrl, sessionId, version, isNew }. The query names the
 *                                      organization the page shows (?organization=<id>)
 *   GET  /api/working-copies/:report   { organization, version }: what the library has now; version is null
 *                                      once the report is deleted there
 *
 * Without a team library, and in a worker of the web gateway, there are none: 404.
 */
const { handle, HttpError } = require('../http.cjs');
const model = require('../data/library-model.cjs');

function registerWorkingCopyRoutes(app, { copies }) {
  const available = () => {
    if (!copies) throw new HttpError('Not found', 404);
    return copies;
  };
  app.post(
    '/api/working-copies/:report',
    handle(req => available().open(model.reportIdOf(req.params.report), req.query)),
  );
  app.get(
    '/api/working-copies/:report',
    handle(req => available().state(model.reportIdOf(req.params.report))),
  );
}

module.exports = { registerWorkingCopyRoutes };
