'use strict';

/**
 * Report library routes over the local library (lib/report-library.cjs): the browser routes the
 * Findings page and the Report library use on the desktop Workbench (in web mode the gateway answers
 * the same paths first), and the worker-only routes the web gateway pulls reports through.
 *
 * The browser routes take the local library or, when a team library is configured, the switch
 * (lib/shared-library/switch.cjs) that answers from it while the member is signed in. Either may
 * answer synchronously or with a promise; a download is a local file ({ path }) or the shared one's
 * bytes ({ content }). The worker-only routes always take the plain local library.
 *
 * The switch also reads DELETE's query: organization=<id or none> says which one the page was loaded
 * with. It is 409 organization_changed without it, or when another one is open, wherever one can be.
 * The local library ignores it.
 */

const { handle, sendError, HttpError } = require('../http.cjs');

// Express 5 applies dotfiles 'ignore' to the whole absolute path; reports live under ~/.threatlint.
const SEND_FILE = { dotfiles: 'allow' };
const GONE = 'The report file is no longer available';

/** Answers a library lookup error, or the file-gone 404 when sending started and then failed. */
function fileFailed(res, error) {
  if (error && !res.headersSent) sendError(res, new HttpError(GONE, 404));
}

/** GET /api/library/{reports,findings,facets}, the reader payload, downloads and DELETE. */
function registerLibraryRoutes(app, { library }) {
  app.get(
    '/api/library/reports',
    handle(req => library.list(req.query)),
  );
  app.get(
    '/api/library/findings',
    handle(req => library.findings(req.query)),
  );
  app.get(
    '/api/library/facets',
    handle(() => library.facets()),
  );
  app.get(
    '/api/library/reports/:id',
    handle(req => library.get(req.params.id)),
  );
  app.get('/api/library/reports/:id/:format', (req, res) => {
    Promise.resolve()
      .then(() => library.file(req.params.id, req.params.format))
      .then(file => {
        if (file.content === undefined)
          return res.download(file.path, file.filename, SEND_FILE, error => fileFailed(res, error));
        // A shared library file: the type is the library's own for the format, never HTML.
        res.attachment(file.filename);
        res.type(file.contentType);
        return res.send(file.content);
      })
      .catch(error => {
        if (res.headersSent) res.destroy();
        else sendError(res, error);
      });
  });
  app.delete(
    '/api/library/reports/:id',
    handle(req => library.remove(req.params.id, req.query)),
  );
}

/**
 * The worker-only routes: 404 Not found unless this Workbench is a profile worker, whose requests
 * already passed the private worker credential check (lib/http.cjs localRequest).
 */
function registerInternalLibraryRoutes(app, { library }) {
  const workerOnly = (_req, res, next) =>
    process.env.THREATLINT_PROFILE_WORKER === '1'
      ? next()
      : res.status(404).json({ error: 'Not found' });
  app.get(
    '/internal/library/manifest',
    workerOnly,
    handle(() => library.manifest()),
  );
  app.get(
    '/internal/library/report/:id',
    workerOnly,
    handle(req => library.published(req.params.id)),
  );
  app.get('/internal/library/report/:id/:format', workerOnly, (req, res) => {
    let file;
    try {
      file = library.bytes(req.params.id, req.params.format);
    } catch (error) {
      return sendError(res, error);
    }
    return res
      .type(file.contentType)
      .sendFile(file.path, SEND_FILE, error => fileFailed(res, error));
  });
  app.delete(
    '/internal/library/report/:id',
    workerOnly,
    handle(req => library.remove(req.params.id)),
  );
}

module.exports = { registerLibraryRoutes, registerInternalLibraryRoutes };
