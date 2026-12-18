'use strict';

const http = require('node:http');
const express = require('express');
const { HttpError } = require('./http.cjs');
const { registerManagementRoutes } = require('./routes/management.cjs');
const { trackerHandoff } = require('./ticket-ingestion.cjs');

/** The worker requests that read the organization's tracker connections (ticket triage, Metrics, MCP). */
const TRACKER_REQUEST =
  /^\/api\/(?:issue-trackers\/[^/]+\/(?:settings|triage)|trackers(?:\/[^/]+\/sync)?|metrics\/(?:trackers|sources)|mcp)\/?$/i;

/** A bounded private call into the current user's isolated worker. The organization registry
 * stays at the gateway; source credentials enter only the requesting member's runtime. */
async function workerCall(workers, user, pathname, body) {
  const lease = await workers.acquire(user);
  try {
    const { worker } = lease;
    return await new Promise((resolve, reject) => {
      const payload = body === undefined ? null : JSON.stringify(body);
      let settled = false;
      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        error ? reject(error) : resolve(value);
      };
      const request = http.request(
        {
          hostname: '127.0.0.1',
          port: worker.port,
          path: pathname,
          method: payload ? 'POST' : 'GET',
          headers: {
            Host: `127.0.0.1:${worker.workerPort}`,
            'x-threatlint-worker': worker.token,
            ...(payload
              ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
              : {}),
          },
        },
        response => {
          let size = 0;
          const chunks = [];
          response.on('data', chunk => {
            size += chunk.length;
            if (size > 10 * 1024 * 1024) {
              finish(new HttpError('The profile response is too large', 502));
              request.destroy();
              return;
            }
            chunks.push(chunk);
          });
          response.on('error', () =>
            finish(new HttpError('Your profile could not be reached', 502)),
          );
          response.on('end', () => {
            if (response.statusCode === 404)
              return finish(new HttpError('Report not found in your profile', 404));
            if (response.statusCode < 200 || response.statusCode >= 300)
              return finish(new HttpError('Your profile could not complete this action', 502));
            try {
              finish(null, JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch {
              finish(new HttpError('Your profile returned an invalid response', 502));
            }
          });
        },
      );
      request.setTimeout(30_000, () => {
        finish(new HttpError('Your profile did not respond in time', 504));
        request.destroy();
      });
      request.on('error', () => finish(new HttpError('Your profile could not be reached', 502)));
      request.end(payload);
    });
  } finally {
    lease.release();
  }
}

/**
 * Mounts the organization management routes. Each scope's registry document is read and written through
 * `documents` (the file adapter unless one is given); its encryption key stays in the scope directory.
 */
function registerGatewayManagement(
  app,
  { scopeDirectory, userForRequest, workers, integrations = {}, documents },
) {
  // This router is mounted after session, organization and role checks and before the worker proxy.
  app.use('/api/management', express.json({ limit: '128kb' }));
  const management = registerManagementRoutes(app, {
    scopeDirectory,
    documents,
    integrations,
    hosted: true,
    actor: req => userForRequest(req).id,
    serviceNowSource: req =>
      workerCall(workers, userForRequest(req), '/internal/management/servicenow/source'),
    serviceNowPage: (req, connection, input) =>
      workerCall(workers, userForRequest(req), '/internal/management/servicenow/page', {
        instance: connection.instance,
        filters: input.filters,
        offset: input.offset,
      }),
    resolveReport: (req, id) => {
      if (typeof id !== 'string' || !/^[a-f0-9-]{36}$/i.test(id))
        throw new HttpError('Report not found', 404);
      return workerCall(
        workers,
        userForRequest(req),
        `/internal/management/report/${encodeURIComponent(id)}`,
      );
    },
    activateSource: (req, connection) =>
      workerCall(workers, userForRequest(req), '/internal/management/source', {
        provider: connection.provider,
        token: connection.token,
        organization: connection.organization || undefined,
      }),
  });
  // Ticket triage and Metrics run in the member's worker, which cannot read this registry. Before a
  // request that may need a tracker is proxied, the worker is handed the organization's chosen tracker
  // rows (trackerHandoff) over the private worker transport, as activateSource hands it a source. The
  // request body is left unread for the proxy. When the registry cannot be read an empty list is handed
  // over, so the worker keeps no row that may have been removed.
  app.use(async (req, _res, next) => {
    if (!TRACKER_REQUEST.test(req.path)) return next();
    let connections = [];
    try {
      connections = trackerHandoff((await management.storeFor(req)).state.connections);
    } catch {
      /* Hand over none rather than rows that may be stale. */
    }
    try {
      await workerCall(workers, userForRequest(req), '/internal/management/trackers', {
        connections,
      });
    } catch {
      /* The proxy reaches the worker next and answers its own error. */
    }
    next();
  });
  return management;
}

module.exports = { registerGatewayManagement, workerCall, TRACKER_REQUEST };
