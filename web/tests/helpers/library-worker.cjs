'use strict';

/**
 * A fake profile worker on loopback that serves the worker-internal library endpoints the gateway pulls
 * from (GET /internal/library/manifest, GET /internal/library/report/:id, GET .../:id/:format and
 * DELETE /internal/library/report/:id), checking the worker token and internal Host as the real worker
 * does. Tests add reports with publish(), change answers with override(), and read requests.
 */
const http = require('node:http');
const crypto = require('node:crypto');

const WORKER_PORT = 3000;

async function startLibraryWorker(t, { token = crypto.randomBytes(8).toString('hex') } = {}) {
  const reports = new Map();
  const requests = [];
  const overrides = new Map();
  const server = http.createServer((req, res) => {
    req.resume();
    requests.push({ method: req.method, url: req.url, headers: req.headers });
    const json = (status, value) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(value));
    };
    if (
      req.headers['x-threatlint-worker'] !== token ||
      req.headers.host !== `127.0.0.1:${WORKER_PORT}`
    )
      return json(403, { error: 'Only same-origin loopback requests are accepted' });
    const override = overrides.get(`${req.method} ${req.url}`);
    if (typeof override === 'function') return override(req, res);
    if (req.method === 'GET' && req.url === '/internal/library/manifest')
      return json(200, {
        reports: [...reports.values()].map(({ report }) => ({
          id: report.id,
          version: report.version,
          title: report.title,
        })),
      });
    const match = /^\/internal\/library\/report\/([^/]+)(?:\/(md|pdf|docx))?$/.exec(req.url);
    const entry = match && reports.get(decodeURIComponent(match[1]));
    if (!entry) return json(404, { error: 'Report not found' });
    if (req.method === 'DELETE' && !match[2]) {
      reports.delete(entry.report.id);
      return json(200, { ok: true });
    }
    if (req.method !== 'GET') return json(404, { error: 'Not found' });
    if (!match[2])
      return json(200, {
        report: entry.report,
        artifacts: Object.fromEntries(
          ['md', 'pdf', 'docx'].map(format => [
            format,
            entry.files[format]
              ? {
                  size: entry.files[format].length,
                  sha256: crypto.createHash('sha256').update(entry.files[format]).digest('hex'),
                }
              : null,
          ]),
        ),
      });
    const content = entry.files[match[2]];
    if (!content) return json(404, { error: 'Report format unavailable' });
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': content.length,
    });
    res.end(content);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  return {
    worker: { port: server.address().port, workerPort: WORKER_PORT, token },
    requests,
    reports,
    /** Serves report (a PublishedReport) with its files ({ md, pdf?, docx? } Buffers). */
    publish(report, files) {
      reports.set(report.id, { report, files });
    },
    /** Answers `${method} ${url}` with handler(req, res) instead of the default. */
    override(key, handler) {
      overrides.set(key, handler);
    },
    fetched: () =>
      requests
        .filter(request => request.method === 'GET' && request.url !== '/internal/library/manifest')
        .map(request => request.url),
  };
}

module.exports = { startLibraryWorker, WORKER_PORT };
