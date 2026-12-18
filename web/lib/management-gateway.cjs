'use strict';

const http = require('node:http');
const express = require('express');
const { HttpError } = require('./http.cjs');
const { registerManagementRoutes } = require('./routes/management.cjs');
const { prepareHandoff, trackerChoices } = require('./ticket-ingestion.cjs');
const { pickActivation } = require('./saved-sources.cjs');
const { activationInput, activationAuth } = require('./connection-activation.cjs');
const { resolveHandoff } = require('./scm-handoff.cjs');
const { privateHostsAllowed } = require('./pinned-https.cjs');

/** The worker requests that read the organization's tracker connections (ticket triage, Metrics, MCP). */
const TRACKER_REQUEST =
  /^\/api\/(?:issue-trackers\/[^/]+\/(?:settings|triage)|trackers(?:\/[^/]+\/sync)?|metrics\/(?:trackers|sources)|mcp)\/?$/i;
/**
 * The worker requests that may start a CLI run reaching a repository: Sidekick (but not polling a job),
 * a DefectDojo or SonarQube post (its Semgrep tuning checkout), and MCP (review sets). Review sets started
 * from the page arrive over the WebSocket: its upgrade hands over the same rows (handScm).
 */
const AVIT_REQUEST =
  /^\/api\/(?:sidekick\/(?!jobs\/).+|sidekick\/jobs|scanners\/[^/]+\/resolve|mcp)\/?$/i;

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
  {
    scopeDirectory,
    userForRequest,
    workers,
    integrations = {},
    documents,
    mayUseScm = () => true,
    scmChanged = () => {},
  },
) {
  // This router is mounted after session, organization and role checks and before the worker proxy.
  app.use('/api/management', express.json({ limit: '128kb' }));
  // A connection saved, connected, made default or deleted changes what the organization's open sockets
  // may hand their runs: once it is answered, scmChanged(req) re-hands every live socket of the scope.
  app.use('/api/management/connections', (req, res, next) => {
    if (req.method !== 'GET' && !/\/(?:test|activate)\/?$/i.test(req.path))
      res.once('finish', () => {
        if (res.statusCode < 300) scmChanged(req);
      });
    next();
  });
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
    // The activation input (connection-activation.cjs): a PAT row's own token or a minted one, never a
    // password or private key, and only the activation fields.
    activateSource: (req, input) =>
      workerCall(
        workers,
        userForRequest(req),
        '/internal/management/source',
        pickActivation(input),
      ),
  });
  const network = {
    fetchImpl: integrations.fetchImpl,
    lookup: integrations.lookup,
    allowPrivate: privateHostsAllowed({ hosted: true }),
  };
  /**
   * Hand the member's worker the organization's source-control connections, resolved here (Entra and
   * GitHub App tokens minted at the gateway; a password or private key never leaves it), for the CLI runs
   * of the request about to be proxied. Only a member whose role may review (mayUseScm, read again on every
   * call) is handed any: anyone else's worker, and a worker whose registry cannot be read, is handed an
   * empty list, so it keeps no connection it may not use or that may have been removed. Never throws.
   */
  async function handScm(req) {
    let connections = [];
    try {
      if (mayUseScm(req))
        ({ connections } = await resolveHandoff(
          (await management.storeFor(req)).state.connections,
          {
            resolve: row => activationInput(row, activationAuth(network)),
          },
        ));
    } catch {
      /* Hand over none rather than rows that may be stale. */
    }
    try {
      await workerCall(workers, userForRequest(req), '/internal/management/scm', { connections });
    } catch {
      /* The proxy reaches the worker next and answers its own error. */
    }
  }
  // Ticket triage and Metrics run in the member's worker, which cannot read this registry. Before a
  // request that may need a tracker is proxied, the worker is handed the organization's chosen tracker
  // rows (prepareHandoff: each provider's default, plus the row ?connection= names) over the private
  // worker transport, as activateSource hands it a source, and every connection triage may name, by id
  // and name only (trackerChoices). The request body is left unread for the proxy. When the registry
  // cannot be read empty lists are handed over, so the worker keeps no row that may have been removed.
  app.use(async (req, _res, next) => {
    if (AVIT_REQUEST.test(req.path)) await handScm(req);
    if (!TRACKER_REQUEST.test(req.path)) return next();
    let connections = [],
      choices = [];
    try {
      const connectionId =
        typeof req.query?.connection === 'string' ? req.query.connection : undefined;
      const rows = (await management.storeFor(req)).state.connections;
      connections = await prepareHandoff(rows, { connectionId });
      choices = trackerChoices(rows);
    } catch {
      connections = [];
      choices = [];
    }
    try {
      await workerCall(workers, userForRequest(req), '/internal/management/trackers', {
        connections,
        choices,
      });
    } catch {
      /* The proxy reaches the worker next and answers its own error. */
    }
    next();
  });
  return Object.assign(management, { handScm });
}

module.exports = { registerGatewayManagement, workerCall, TRACKER_REQUEST, AVIT_REQUEST };
